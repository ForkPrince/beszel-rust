use crate::config::{bytes_to_megabytes, get_env, parse_duration, round_two};
use crate::monitoring::wildcard_match;
use crate::wire::ContainerStats;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[derive(Clone, Debug)]
enum Endpoint {
    Unix(String),
    Tcp(String),
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&data[..pos]);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        let end = size.min(data.len());
        out.extend_from_slice(&data[..end]);
        data = &data[end..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        } else {
            break;
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct DockerManager {
    endpoint: Option<Endpoint>,
    timeout: Duration,
    pub is_podman: bool,
    exclude: Vec<String>,
    prev: HashMap<u16, HashMap<String, PrevContainer>>,
    cache: HashMap<String, ContainerStats>,
}

#[derive(Clone, Debug, Default)]
struct PrevContainer {
    cpu_container: u64,
    cpu_system: u64,
    read: Option<Instant>,
    net_sent: u64,
    net_recv: u64,
    net_at: Option<Instant>,
}

#[derive(Debug, Deserialize)]
struct ApiContainer {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Names", default)]
    names: Vec<String>,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "Health", default)]
    health: Option<ApiHealth>,
    #[serde(rename = "Ports", default)]
    ports: Vec<ApiPort>,
    #[serde(rename = "Labels", default)]
    labels: Option<HashMap<String, String>>,
}

#[derive(Debug, Default, Deserialize)]
struct ApiHealth {
    #[serde(rename = "Status", default)]
    status: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
struct ApiPort {
    #[serde(rename = "PublicPort", default)]
    public_port: u16,
    #[serde(rename = "IP", default)]
    ip: String,
}

#[derive(Debug, Default, Deserialize)]
struct ApiStats {
    #[serde(rename = "cpu_stats", default)]
    cpu_stats: CpuStats,
    #[serde(rename = "memory_stats", default)]
    memory_stats: MemoryStats,
    #[serde(rename = "networks", default)]
    networks: HashMap<String, NetStats>,
}

#[derive(Debug, Default, Deserialize)]
struct CpuStats {
    #[serde(rename = "cpu_usage", default)]
    cpu_usage: CpuUsage,
    #[serde(rename = "system_cpu_usage", default)]
    system_cpu_usage: u64,
    #[serde(rename = "online_cpus", default)]
    online_cpus: u32,
}

#[derive(Debug, Default, Deserialize)]
struct CpuUsage {
    #[serde(rename = "total_usage", default)]
    total_usage: u64,
}

#[derive(Debug, Default, Deserialize)]
struct MemoryStats {
    #[serde(rename = "usage", default)]
    usage: u64,
    #[serde(rename = "stats", default)]
    stats: MemoryStatsStats,
}

#[derive(Debug, Default, Deserialize)]
struct MemoryStatsStats {
    #[serde(rename = "cache", default)]
    cache: u64,
    #[serde(rename = "inactive_file", default)]
    inactive_file: u64,
}

#[derive(Debug, Default, Deserialize)]
struct NetStats {
    #[serde(rename = "rx_bytes", default)]
    rx_bytes: u64,
    #[serde(rename = "tx_bytes", default)]
    tx_bytes: u64,
}

impl DockerManager {
    pub fn new() -> Self {
        let host = match get_env("DOCKER_HOST") {
            Some(v) if v.is_empty() => {
                return Self {
                    endpoint: None,
                    timeout: Duration::from_millis(2100),
                    is_podman: false,
                    exclude: Vec::new(),
                    prev: HashMap::new(),
                    cache: HashMap::new(),
                };
            }
            Some(v) => v,
            None => {
                let uid = unsafe { libc::getuid() };
                let podman = format!("/run/user/{uid}/podman/podman.sock");
                if std::path::Path::new("/var/run/docker.sock").exists() {
                    format!("unix:///var/run/docker.sock")
                } else if std::path::Path::new(&podman).exists() {
                    format!("unix://{podman}")
                } else {
                    "unix:///var/run/docker.sock".to_string()
                }
            }
        };
        let endpoint = if let Some(rest) = host.strip_prefix("unix://") {
            Some(Endpoint::Unix(rest.to_string()))
        } else if let Some(rest) = host.strip_prefix("tcp://") {
            Some(Endpoint::Tcp(rest.to_string()))
        } else if let Some(rest) = host.strip_prefix("http://") {
            Some(Endpoint::Tcp(rest.to_string()))
        } else if let Some(rest) = host.strip_prefix("https://") {
            Some(Endpoint::Tcp(rest.to_string()))
        } else {
            None
        };
        let timeout = get_env("DOCKER_TIMEOUT")
            .and_then(|v| parse_duration(&v))
            .unwrap_or(Duration::from_millis(2100));
        let exclude = get_env("EXCLUDE_CONTAINERS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            endpoint,
            timeout,
            is_podman: false,
            exclude,
            prev: HashMap::new(),
            cache: HashMap::new(),
        }
    }

    async fn request(&mut self, path: &str) -> Result<HttpResponse, String> {
        let Some(endpoint) = self.endpoint.clone() else {
            return Err("docker not configured".to_string());
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Docker-Client/\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        let fut = async move {
            let raw = match endpoint {
                Endpoint::Unix(path) => {
                    let mut stream = UnixStream::connect(&path).await?;
                    stream.write_all(request.as_bytes()).await?;
                    let mut buf = Vec::new();
                    stream.read_to_end(&mut buf).await?;
                    buf
                }
                Endpoint::Tcp(addr) => {
                    let mut stream = tokio::net::TcpStream::connect(&addr).await?;
                    stream.write_all(request.as_bytes()).await?;
                    let mut buf = Vec::new();
                    stream.read_to_end(&mut buf).await?;
                    buf
                }
            };
            Ok::<Vec<u8>, std::io::Error>(raw)
        };
        let raw = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| "docker request timed out".to_string())?
            .map_err(|e| e.to_string())?;
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("invalid docker response".to_string());
        };
        let head = String::from_utf8_lossy(&raw[..split]);
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let body = &raw[split + 4..];
        let body = if headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false)
        {
            decode_chunked(body)
        } else {
            body.to_vec()
        };
        if let Some(server) = headers.get("server") {
            if server.starts_with("Libpod") {
                self.is_podman = true;
            }
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    pub fn mark_podman(&mut self, podman: bool) {
        if podman {
            self.is_podman = true;
        }
    }

    pub async fn refresh_host(&mut self) -> (bool, String, String, i64, u64) {
        // Returns (podman, os, kernel, ncpu, memtotal)
        let mut info = (self.is_podman, String::new(), String::new(), 0i64, 0u64);
        if let Ok(resp) = self.request("/info").await {
            if resp.status == 200 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
                    if let Some(os) = v.get("OperatingSystem").and_then(|x| x.as_str()) {
                        info.1 = os.to_string();
                    }
                    if let Some(k) = v.get("KernelVersion").and_then(|x| x.as_str()) {
                        info.2 = k.to_string();
                    }
                    if let Some(n) = v.get("NCPU").and_then(|x| x.as_i64()) {
                        info.3 = n;
                    }
                    if let Some(m) = v.get("MemTotal").and_then(|x| x.as_u64()) {
                        info.4 = m;
                    }
                }
            }
        }
        info
    }

    pub async fn collect(&mut self, cache_time_ms: u16) -> Vec<ContainerStats> {
        if self.endpoint.is_none() {
            return Vec::new();
        }
        let resp = match self.request("/containers/json").await {
            Ok(r) if r.status == 200 => r,
            _ => return Vec::new(),
        };
        let containers: Vec<ApiContainer> = match serde_json::from_slice(&resp.body) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        let mut valid = std::collections::HashSet::new();
        let now = Instant::now();
        for ctr in containers {
            if ctr.id.len() < 12 {
                continue;
            }
            let id = ctr.id[..12].to_string();
            let raw_name = ctr
                .names
                .first()
                .map(|n| n.trim_start_matches('/').to_string())
                .unwrap_or_else(|| id.clone());
            if self.exclude.iter().any(|p| wildcard_match(p, &raw_name)) {
                continue;
            }
            valid.insert(id.clone());
            let name = if let Some(labels) = &ctr.labels {
                let template = get_env("CONTAINER_NAME_LABEL").unwrap_or_default();
                if !template.is_empty() {
                    let mut rendered = template.clone();
                    for (k, v) in labels {
                        rendered = rendered.replace(&format!("{{{k}}}"), v);
                    }
                    if rendered != template {
                        rendered
                    } else {
                        raw_name.clone()
                    }
                } else {
                    raw_name.clone()
                }
            } else {
                raw_name.clone()
            };
            let (status_text, health) = parse_docker_status(&ctr.status);
            let stats_resp = match self
                .request(&format!("/containers/{id}/stats?stream=0&one-shot=1"))
                .await
            {
                Ok(r) if r.status == 200 => r,
                _ => continue,
            };
            let api: ApiStats = match serde_json::from_slice(&stats_resp.body) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let prev_ref = self.prev.entry(cache_time_ms).or_default();
            let prev = prev_ref.get(&id).cloned().unwrap_or_default();
            let cpu_container = api.cpu_stats.cpu_usage.total_usage;
            let cpu_system = api.cpu_stats.system_cpu_usage;
            let mut cpu_pct = 0.0;
            if let Some(prev_read) = prev.read {
                if prev.cpu_container > 0 && cpu_container >= prev.cpu_container {
                    let cpu_delta = cpu_container - prev.cpu_container;
                    if self.is_podman && api.cpu_stats.online_cpus > 0 {
                        let elapsed_ns = now.duration_since(prev_read).as_nanos() as u64;
                        let capacity = elapsed_ns.saturating_mul(api.cpu_stats.online_cpus as u64);
                        if capacity > 0 {
                            cpu_pct = cpu_delta as f64 / capacity as f64 * 100.0;
                        }
                    } else if cpu_system > prev.cpu_system && prev.cpu_system > 0 {
                        let sys_delta = cpu_system - prev.cpu_system;
                        if sys_delta > 0 {
                            cpu_pct = cpu_delta as f64 / sys_delta as f64 * 100.0;
                        }
                    }
                }
            }
            let mut mem_usage = api.memory_stats.usage;
            let cache = if api.memory_stats.stats.inactive_file > 0 {
                api.memory_stats.stats.inactive_file
            } else {
                api.memory_stats.stats.cache
            };
            mem_usage = mem_usage.saturating_sub(cache);
            if mem_usage > 100 * 1024 * 1024 * 1024 * 1024 {
                mem_usage = 0;
            }
            let total_sent: u64 = api.networks.values().map(|n| n.tx_bytes).sum();
            let total_recv: u64 = api.networks.values().map(|n| n.rx_bytes).sum();
            let (sent_rate, recv_rate) = if let Some(prev_read) = prev.net_at {
                let elapsed_ms = now.duration_since(prev_read).as_millis() as u64;
                if elapsed_ms > 0 {
                    let ds = if total_sent >= prev.net_sent {
                        total_sent - prev.net_sent
                    } else {
                        0
                    };
                    let dr = if total_recv >= prev.net_recv {
                        total_recv - prev.net_recv
                    } else {
                        0
                    };
                    let s = ds.saturating_mul(1000) / elapsed_ms;
                    let r = dr.saturating_mul(1000) / elapsed_ms;
                    (
                        if s > 5_000_000_000 { 0 } else { s },
                        if r > 5_000_000_000 { 0 } else { r },
                    )
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };
            prev_ref.insert(
                id.clone(),
                PrevContainer {
                    cpu_container,
                    cpu_system,
                    read: Some(now),
                    net_sent: total_sent,
                    net_recv: total_recv,
                    net_at: Some(now),
                },
            );
            let health_val = match ctr
                .health
                .as_ref()
                .map(|h| h.status.to_ascii_lowercase())
                .unwrap_or_default()
                .as_str()
            {
                "starting" => 1,
                "healthy" => 2,
                "unhealthy" => 3,
                _ => health,
            };
            let mut ports = ctr.ports.clone();
            ports.sort_by(|a, b| {
                a.public_port
                    .cmp(&b.public_port)
                    .then_with(|| a.ip.cmp(&b.ip))
            });
            let mut seen = std::collections::HashSet::new();
            let mut port_parts = Vec::new();
            for p in ports {
                if p.public_port == 0 {
                    continue;
                }
                let key_ip = if p.ip == "0.0.0.0" || p.ip == "::" {
                    ""
                } else {
                    p.ip.as_str()
                };
                let key = format!("{key_ip}:{}", p.public_port);
                if !seen.insert(key) {
                    continue;
                }
                if key_ip.is_empty() {
                    port_parts.push(p.public_port.to_string());
                } else {
                    port_parts.push(format!("{key_ip}:{}", p.public_port));
                }
            }
            let item = ContainerStats {
                name,
                cpu: round_two(cpu_pct),
                mem: bytes_to_megabytes(mem_usage as f64),
                network_sent: 0.0,
                network_recv: 0.0,
                bandwidth: [sent_rate, recv_rate],
                health: health_val,
                status: status_text,
                id: id.clone(),
                image: ctr.image,
                ports: port_parts.join(", "),
                update_available: false,
            };
            self.cache.insert(id, item.clone());
            out.push(item);
        }
        self.cache.retain(|id, _| valid.contains(id));
        if let Some(prev) = self.prev.get_mut(&cache_time_ms) {
            prev.retain(|id, _| valid.contains(id));
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub async fn get_logs(&mut self, id: &str) -> Result<String, String> {
        if !valid_container_id(id) {
            return Err("invalid container id".to_string());
        }
        let resp = self
            .request(&format!(
                "/containers/{id}/logs?timestamps=1&stdout=1&stderr=1&tail=200"
            ))
            .await?;
        if resp.status != 200 {
            return Err(format!("logs request failed: {}", resp.status));
        }
        let multiplexed = resp
            .headers
            .get("content-type")
            .map(|v| v.ends_with("multiplexed-stream"))
            .unwrap_or(false)
            || (resp.body.len() >= 8
                && (resp.body[0] == 1 || resp.body[0] == 2)
                && resp.body[1] == 0
                && resp.body[2] == 0
                && resp.body[3] == 0);
        let mut data = Vec::new();
        if multiplexed {
            let mut pos = 0usize;
            let mut total = 0usize;
            while pos + 8 <= resp.body.len() {
                let len = u32::from_be_bytes([
                    resp.body[pos + 4],
                    resp.body[pos + 5],
                    resp.body[pos + 6],
                    resp.body[pos + 7],
                ]) as usize;
                pos += 8;
                if len > 1024 * 1024 || total + len > 4 * 1024 * 1024 {
                    break;
                }
                let end = (pos + len).min(resp.body.len());
                data.extend_from_slice(&resp.body[pos..end]);
                total += end - pos;
                pos = end;
            }
        } else {
            data.extend_from_slice(&resp.body[..resp.body.len().min(4 * 1024 * 1024)]);
        }
        let text = String::from_utf8_lossy(&data).to_string();
        Ok(strip_ansi(&text))
    }

    pub async fn get_info(&mut self, id: &str) -> Result<String, String> {
        if !valid_container_id(id) {
            return Err("invalid container id".to_string());
        }
        let resp = self.request(&format!("/containers/{id}/json")).await?;
        if resp.status != 200 {
            return Err(format!("container info request failed: {}", resp.status));
        }
        let mut value: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
        if let Some(config) = value.get_mut("Config").and_then(|v| v.as_object_mut()) {
            config.remove("Env");
        }
        serde_json::to_string(&value).map_err(|e| e.to_string())
    }
}

fn valid_container_id(id: &str) -> bool {
    (12..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_hexdigit())
}

fn strip_ansi(input: &str) -> String {
    // Minimal CSI/OSC stripping equivalent to the agent's regex.
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\x07' {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_docker_status(status: &str) -> (String, u8) {
    let trimmed = status.trim();
    if trimmed.is_empty() {
        return (String::new(), 0);
    }
    let trimmed = trimmed.replacen("About ", "", 1);
    if let Some(open) = trimmed.rfind('(') {
        if trimmed.ends_with(')') {
            let status_text = trimmed[..open].trim();
            let mut health_text = trimmed[open + 1..trimmed.len() - 1].trim();
            if let Some((prefix, rest)) = health_text.split_once(':') {
                let p = prefix.trim().to_ascii_lowercase();
                if p == "health" || p == "health status" {
                    health_text = rest.trim();
                }
            }
            let health = match health_text.to_ascii_lowercase().as_str() {
                "none" => Some(0),
                "starting" => Some(1),
                "healthy" => Some(2),
                "unhealthy" => Some(3),
                _ => None,
            };
            if let Some(h) = health {
                return (
                    if status_text.is_empty() {
                        trimmed.to_string()
                    } else {
                        status_text.to_string()
                    },
                    h,
                );
            }
        }
    }
    (trimmed.to_string(), 0)
}
