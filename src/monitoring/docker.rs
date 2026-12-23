use crate::config::{bytes_to_megabytes, get_env, parse_duration, round_two};
use crate::monitoring::wildcard_match;
use crate::wire::ContainerStats;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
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
    image_updates_disabled: bool,
    image_updates: Arc<Mutex<HashMap<String, (bool, Option<Instant>)>>>,
    image_updates_running: Arc<Mutex<bool>>,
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
                    image_updates_disabled: true,
                    image_updates: Default::default(),
                    image_updates_running: Default::default(),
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
            image_updates_disabled: get_env("DOCKER_IMAGE_CHECK")
                .map(|v| v == "false")
                .unwrap_or(false),
            image_updates: Default::default(),
            image_updates_running: Default::default(),
        }
    }

    fn cached_image_update(&self, image: &str) -> bool {
        let Some(parsed) = normalize_image_reference(image) else {
            return false;
        };
        let key = format!("{}/{}:{}", parsed.registry, parsed.repository, parsed.tag);
        self.image_updates
            .lock()
            .unwrap()
            .get(&key)
            .map(|(available, _)| *available)
            .unwrap_or(false)
    }

    /// Start at most one background hourly batch of registry checks.
    fn refresh_image_updates(&self, images: &[String]) {
        if self.image_updates_disabled || self.endpoint.is_none() {
            return;
        }
        let mut pending: Vec<(String, ImageRef, String)> = Vec::new();
        {
            let mut updates = self.image_updates.lock().unwrap();
            let mut active = std::collections::HashSet::new();
            for image in images {
                let Some(parsed) = normalize_image_reference(image) else {
                    continue;
                };
                let key = format!("{}/{}:{}", parsed.registry, parsed.repository, parsed.tag);
                active.insert(key.clone());
                let entry = updates.entry(key.clone()).or_insert((false, None));
                let stale = entry
                    .1
                    .map(|at| at.elapsed() >= Duration::from_secs(3600))
                    .unwrap_or(true);
                if stale {
                    pending.push((key, parsed, image.clone()));
                }
            }
            updates.retain(|key, _| active.contains(key));
        }
        if pending.is_empty() {
            return;
        }
        {
            let mut running = self.image_updates_running.lock().unwrap();
            if *running {
                return;
            }
            *running = true;
        }
        let endpoint = self.endpoint.clone();
        let timeout = self.timeout;
        let updates = self.image_updates.clone();
        let running = self.image_updates_running.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            // Limit auxiliary requests: check sequentially in one task.
            for (key, parsed, image) in pending {
                let available = check_image_update(&endpoint, timeout, &client, &parsed, &image)
                    .await
                    .unwrap_or_else(|e| {
                        log::debug!("Image update check failed for {key}: {e}");
                        false
                    });
                updates
                    .lock()
                    .unwrap()
                    .insert(key, (available, Some(Instant::now())));
            }
            *running.lock().unwrap() = false;
        });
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
        let images: Vec<String> = containers.iter().map(|c| c.image.clone()).collect();
        self.refresh_image_updates(&images);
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
                update_available: self.cached_image_update(&ctr.image),
                image: ctr.image,
                ports: port_parts.join(", "),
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

// ---------------------------------------------------------------------------
// Container image update check (DOCKER_IMAGE_CHECK=false disables), matching
// the Go agent: hourly background batch comparing Docker's recorded repo
// digests with the registry manifest digest. Digest-pinned refs never update.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub tag: String,
}

/// Normalize an image reference the way distribution/reference does:
/// docker.io + library/ defaults, :latest default tag. Returns None for
/// digest-pinned or unparseable references.
pub fn normalize_image_reference(image: &str) -> Option<ImageRef> {
    let image = image.trim();
    if image.is_empty() || image.contains('@') {
        return None;
    }
    let (first, rest) = match image.split_once('/') {
        Some((first, rest)) => (first, Some(rest)),
        None => (image, None),
    };
    let (registry, path) = if rest.is_some()
        && (first.contains('.') || first.contains(':') || first == "localhost")
    {
        (first.to_string(), rest.unwrap().to_string())
    } else {
        ("docker.io".to_string(), image.to_string())
    };
    let (repository, tag) = match path.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') && !tag.is_empty() => {
            (repo.to_string(), tag.to_string())
        }
        _ => (path, "latest".to_string()),
    };
    let repository = if registry == "docker.io" && !repository.contains('/') {
        format!("library/{repository}")
    } else {
        repository
    };
    if repository.is_empty() {
        return None;
    }
    Some(ImageRef {
        registry,
        repository,
        tag,
    })
}

fn canonical_registry(registry: &str) -> &str {
    if registry == "index.docker.io" {
        "docker.io"
    } else {
        registry
    }
}

fn same_registry(a: &str, b: &str) -> bool {
    let (a, b) = (canonical_registry(a), canonical_registry(b));
    a == b || (a == "ghcr.io" && b == "lscr.io") || (a == "lscr.io" && b == "ghcr.io")
}

/// Digests from RepoDigests belonging to the requested repository.
pub fn matching_repo_digests(
    repo_digests: &[String],
    registry: &str,
    repository: &str,
) -> Vec<String> {
    let mut digests = Vec::new();
    for entry in repo_digests {
        let entry = entry.trim();
        let Some((repo_part, digest)) = entry.rsplit_once('@') else {
            continue;
        };
        if repo_part.is_empty() || digest.is_empty() || repo_part.contains('@') {
            continue;
        }
        // RepoDigests entries are untagged repository@digest; parse the
        // repository part by appending a dummy tag check: a ':' after
        // the last '/' would mean a tag is present.
        let after_slash = repo_part.rsplit('/').next().unwrap_or(repo_part);
        if after_slash.contains(':') {
            continue;
        }
        let Some(parsed) = normalize_image_reference(&format!("{repo_part}:latest")) else {
            continue;
        };
        if parsed.repository != repository || !same_registry(&parsed.registry, registry) {
            continue;
        }
        if digest.starts_with("sha256:") && digest.len() == 7 + 64 {
            digests.push(digest.to_string());
        }
    }
    digests
}

async fn registry_token(
    client: &reqwest::Client,
    registry: &str,
    repository: &str,
) -> Result<String, String> {
    let auth_url = match registry {
        "docker.io" => format!(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3A{}%3Apull",
            repository.replace('/', "%2F")
        ),
        "ghcr.io" | "lscr.io" => format!(
            "https://ghcr.io/token?service=ghcr.io&scope=repository%3A{}%3Apull",
            repository.replace('/', "%2F")
        ),
        _ => return Ok(String::new()),
    };
    let resp = client
        .get(&auth_url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("registry auth failed: {}", resp.status()));
    }
    let value: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let token = value
        .get("token")
        .or_else(|| value.get("access_token"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if token.is_empty() {
        return Err("registry auth response contained no token".to_string());
    }
    Ok(token.to_string())
}

async fn registry_digest(
    client: &reqwest::Client,
    image: &ImageRef,
) -> Result<String, String> {
    let token = registry_token(client, &image.registry, &image.repository).await?;
    let host = if image.registry == "docker.io" {
        "registry-1.docker.io"
    } else {
        &image.registry
    };
    let url = format!(
        "https://{host}/v2/{}/manifests/{}",
        image.repository, image.tag
    );
    let mut request = client
        .head(&url)
        .timeout(Duration::from_secs(10))
        .header(
            "Accept",
            "application/vnd.docker.distribution.manifest.list.v2+json, \
             application/vnd.docker.distribution.manifest.v2+json, \
             application/vnd.oci.image.manifest.v1+json, \
             application/vnd.oci.image.index.v1+json",
        );
    if !token.is_empty() {
        request = request.bearer_auth(token);
    }
    let resp = request.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("manifest request failed: {}", resp.status()));
    }
    let digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    if !digest.starts_with("sha256:") {
        return Err("manifest response had no valid digest".to_string());
    }
    Ok(digest)
}

#[cfg(test)]
mod image_update_tests {
    use super::*;

    #[test]
    fn normalizes_references() {
        assert_eq!(
            normalize_image_reference("nginx"),
            Some(ImageRef {
                registry: "docker.io".into(),
                repository: "library/nginx".into(),
                tag: "latest".into()
            })
        );
        assert_eq!(
            normalize_image_reference("ghcr.io/forkprince/beszel-rust/nvidia:slim")
                .unwrap()
                .repository,
            "forkprince/beszel-rust/nvidia"
        );
        assert!(normalize_image_reference("nginx@sha256:abc").is_none());
    }

    #[test]
    fn matches_repo_digests() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let entries = vec![
            format!("docker.io/library/nginx@{digest}"),
            format!("ghcr.io/other/nginx@sha256:{}", "b".repeat(64)),
        ];
        assert_eq!(
            matching_repo_digests(&entries, "docker.io", "library/nginx"),
            vec![digest]
        );
    }
}


async fn request_endpoint(
    endpoint: &Endpoint,
    timeout: Duration,
    path: &str,
) -> Result<HttpResponse, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Docker-Client/\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    let endpoint = endpoint.clone();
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
    let raw = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "docker request timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("invalid docker response".to_string());
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap_or("")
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
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn check_image_update(
    endpoint: &Option<Endpoint>,
    timeout: Duration,
    client: &reqwest::Client,
    parsed: &ImageRef,
    image: &str,
) -> Result<bool, String> {
    let Some(endpoint) = endpoint else {
        return Err("docker not configured".to_string());
    };
    let encoded = image.replace('/', "%2F").replace(':', "%3A");
    let resp = request_endpoint(endpoint, timeout, &format!("/images/{encoded}/json")).await?;
    if resp.status != 200 {
        return Err(format!("inspect image failed: {}", resp.status));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
    let repo_digests: Vec<String> = value
        .get("RepoDigests")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let local = matching_repo_digests(&repo_digests, &parsed.registry, &parsed.repository);
    if local.is_empty() {
        return Err("no local repo digest for image".to_string());
    }
    let remote = registry_digest(client, parsed).await?;
    Ok(!local.contains(&remote))
}
