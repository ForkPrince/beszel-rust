use crate::config::{bytes_to_megabytes, get_env, http_client, parse_duration, round_two};
use crate::monitoring::wildcard_match;
use crate::wire::ContainerStats;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

#[derive(Clone, Debug)]
enum Endpoint {
    Unix(String),
    Tcp(String),
    TlsTcp(String, String),
    #[cfg(windows)]
    NamedPipe(String),
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

async fn transport_request(endpoint: &Endpoint, request: &str) -> std::io::Result<Vec<u8>> {
    match endpoint {
        Endpoint::Unix(path) => {
            #[cfg(unix)]
            {
                let mut stream = UnixStream::connect(path).await?;
                stream.write_all(request.as_bytes()).await?;
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await?;
                Ok(buf)
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "unix docker socket is not supported on Windows",
                ))
            }
        }
        Endpoint::Tcp(addr) => {
            let mut stream = tokio::net::TcpStream::connect(addr).await?;
            stream.write_all(request.as_bytes()).await?;
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await?;
            Ok(buf)
        }
        Endpoint::TlsTcp(addr, server_name) => {
            // Go sends https DOCKER_HOST requests in plaintext (its
            // requests are http://localhost); use real TLS instead.
            let stream = tokio::net::TcpStream::connect(addr).await?;
            let name = rustls::pki_types::ServerName::try_from(server_name.clone())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let connector = tokio_rustls::TlsConnector::from(docker_tls_config());
            let mut stream = connector.connect(name, stream).await?;
            stream.write_all(request.as_bytes()).await?;
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await?;
            Ok(buf)
        }
        #[cfg(windows)]
        Endpoint::NamedPipe(path) => {
            let mut stream =
                tokio::net::windows::named_pipe::ClientOptions::new().open(path)?;
            stream.write_all(request.as_bytes()).await?;
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await?;
            Ok(buf)
        }
    }
}

fn docker_tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<std::sync::Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            if let Some(path) = get_env("CA_CERT_FILE").filter(|v| !v.is_empty()) {
                if let Ok(pem) = std::fs::read(&path) {
                    use rustls::pki_types::pem::PemObject;
                    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem).flatten() {
                        let _ = roots.add(cert);
                    }
                }
            }
            std::sync::Arc::new(
                rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                    crate::tls_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
            )
        })
        .clone()
}

/// Parse DOCKER_HOST like Go: unix/tcp/http/https (npipe on Windows);
/// anything else is a startup error, not silently no containers.
fn parse_docker_host(host: &str) -> Result<Endpoint, String> {
    let Some((scheme, rest)) = host.split_once("://") else {
        return Err(format!("Invalid DOCKER_HOST scheme={host}"));
    };
    match scheme {
        "unix" => Ok(Endpoint::Unix(rest.to_string())),
        "tcp" | "http" | "https" => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() {
                return Err(format!("Invalid DOCKER_HOST scheme={scheme}"));
            }
            if scheme == "https" {
                let server_name = authority
                    .rsplit_once(':')
                    .filter(|(h, _)| !h.is_empty() && !h.ends_with(']'))
                    .map(|(h, _)| h)
                    .unwrap_or(authority)
                    .trim_matches(['[', ']'])
                    .to_string();
                Ok(Endpoint::TlsTcp(authority.to_string(), server_name))
            } else {
                Ok(Endpoint::Tcp(authority.to_string()))
            }
        }
        #[cfg(windows)]
        "npipe" => Ok(Endpoint::NamedPipe(rest.to_string())),
        _ => Err(format!("Invalid DOCKER_HOST scheme={scheme}")),
    }
}

/// DOCKER_TIMEOUT like Go time.ParseDuration; zero/negative means no
/// timeout (http.Client semantics), invalid is a startup error.
fn parse_docker_timeout(raw: &str) -> Result<Duration, String> {
    if let Some(rest) = raw.strip_prefix('-') {
        parse_duration(rest).map(|_| Duration::ZERO).ok_or_else(|| {
            format!("time: invalid duration {raw:?}")
        })
    } else {
        parse_duration(raw).ok_or_else(|| format!("time: invalid duration {raw:?}"))
    }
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

/// CONTAINER_NAME_LABEL template, matching Go: either a plain label key
/// ("coolify.serviceName") or a template referencing labels with ${key}
/// and literal text ("${coolify.projectName} - ${coolify.serviceName}"),
/// with $$ for a literal dollar sign.
#[derive(Clone, Debug)]
struct ContainerNameTemplate {
    parts: Vec<NameTemplatePart>,
}

#[derive(Clone, Debug)]
enum NameTemplatePart {
    Literal(String),
    Key(String),
}

fn parse_container_name_template(value: &str) -> Result<ContainerNameTemplate, String> {
    let value = value.trim();
    if !value.contains('$') {
        return Ok(ContainerNameTemplate {
            parts: vec![NameTemplatePart::Key(value.to_string())],
        });
    }
    let bytes = value.as_bytes();
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            // Push the whole char, not a single byte of a UTF-8 sequence.
            let ch_len = value[i..].chars().next().unwrap().len_utf8();
            literal.push_str(&value[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        let rest = &value[i + 1..];
        if let Some(after) = rest.strip_prefix('$') {
            let _ = after;
            literal.push('$');
            i += 2;
        } else if rest.starts_with('{') {
            let Some(end) = rest.find('}') else {
                return Err(format!("unterminated ${{ at position {i}"));
            };
            let key = rest[1..end].trim();
            if key.is_empty() {
                return Err(format!("empty label name in ${{}} at position {i}"));
            }
            if !literal.is_empty() {
                parts.push(NameTemplatePart::Literal(std::mem::take(&mut literal)));
            }
            parts.push(NameTemplatePart::Key(key.to_string()));
            i += end + 2;
        } else {
            return Err(format!(
                "use ${{label}} to reference a label (or $$ for a literal $) at position {i}"
            ));
        }
    }
    if !literal.is_empty() {
        parts.push(NameTemplatePart::Literal(literal));
    }
    Ok(ContainerNameTemplate { parts })
}

impl ContainerNameTemplate {
    /// None when any referenced label is missing or empty, so the caller
    /// keeps the Docker name instead of a partial one.
    fn render(&self, labels: &HashMap<String, String>) -> Option<String> {
        let mut name = String::new();
        for part in &self.parts {
            match part {
                NameTemplatePart::Literal(text) => name.push_str(text),
                NameTemplatePart::Key(key) => {
                    let value = labels.get(key).map(|v| v.trim()).unwrap_or("");
                    if value.is_empty() {
                        return None;
                    }
                    name.push_str(value);
                }
            }
        }
        let name = name.trim().to_string();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }
}

/// Resolve display names for a container list: the rendered label name is
/// used when complete and unique; containers rendering to the same name
/// (replicas) keep their Docker name so their series are never merged.
/// Excluded containers keep their Docker name and take no part in
/// collision detection, like Go.
fn resolve_container_names(
    template: Option<&ContainerNameTemplate>,
    containers: &[(String, Option<&HashMap<String, String>>, bool)],
) -> Vec<String> {
    let mut candidates: Vec<Option<String>> = Vec::with_capacity(containers.len());
    let mut from_label: Vec<bool> = Vec::with_capacity(containers.len());
    for (docker_name, labels, excluded) in containers {
        if *excluded {
            candidates.push(None);
            from_label.push(false);
            continue;
        }
        let rendered = template.and_then(|t| labels.and_then(|labels| t.render(labels)));
        from_label.push(rendered.is_some());
        candidates.push(Some(rendered.unwrap_or_else(|| docker_name.clone())));
    }
    loop {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for candidate in candidates.iter().flatten() {
            *counts.entry(candidate.clone()).or_insert(0) += 1;
        }
        let mut changed = false;
        for (i, candidate) in candidates.iter_mut().enumerate() {
            if from_label[i] {
                if let Some(name) = candidate {
                    if counts[name.as_str()] > 1 {
                        *name = containers[i].0.clone();
                        from_label[i] = false;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    containers
        .iter()
        .zip(candidates)
        .map(|((docker_name, _, _), candidate)| candidate.unwrap_or_else(|| docker_name.clone()))
        .collect()
}

#[derive(Clone, Debug)]
pub struct DockerManager {
    endpoint: Option<Endpoint>,
    timeout: Duration,
    pub is_podman: bool,
    is_windows: bool,
    exclude: Vec<String>,
    prev: HashMap<u16, HashMap<String, PrevContainer>>,
    cache: HashMap<String, ContainerStats>,
    image_updates_disabled: bool,
    image_updates: Arc<Mutex<HashMap<String, (bool, Option<Instant>)>>>,
    image_updates_running: Arc<Mutex<bool>>,
    include_stopped: bool,
    last_block_io: HashMap<u16, HashMap<String, BlockIoSample>>,
    has_block_io: bool,
    name_template: Option<ContainerNameTemplate>,
}

#[derive(Clone, Copy, Debug, Default)]
struct BlockIoSample {
    bytes: [u64; 2],
    time_nanos: i128,
}

#[derive(Clone, Debug, Default)]
struct PrevContainer {
    cpu_container: u64,
    cpu_system: u64,
    read: Option<Instant>,
    read_nanos: i128,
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
    #[serde(rename = "State", default)]
    state: String,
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
    #[serde(rename = "read", default)]
    read: String,
    #[serde(rename = "num_procs", default)]
    num_procs: u32,
    #[serde(rename = "blkio_stats", default)]
    blkio_stats: Option<BlkioStats>,
    #[serde(rename = "cpu_stats", default)]
    cpu_stats: CpuStats,
    #[serde(rename = "memory_stats", default)]
    memory_stats: MemoryStats,
    #[serde(rename = "networks", default)]
    networks: HashMap<String, NetStats>,
}

#[derive(Debug, Default, Deserialize)]
struct BlkioStats {
    #[serde(rename = "io_service_bytes_recursive", default)]
    io_service_bytes_recursive: Option<Vec<BlkioStatEntry>>,
}

#[derive(Debug, Default, Deserialize)]
struct BlkioStatEntry {
    #[serde(rename = "op", default)]
    op: String,
    #[serde(rename = "value", default)]
    value: u64,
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
    #[serde(rename = "privateworkingset", default)]
    private_working_set: u64,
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
                    is_windows: false,
                    exclude: Vec::new(),
                    prev: HashMap::new(),
                    cache: HashMap::new(),
                    image_updates_disabled: true,
                    image_updates: Default::default(),
                    image_updates_running: Default::default(),
                    include_stopped: false,
                    last_block_io: HashMap::new(),
                    has_block_io: false,
                    name_template: None,
                };
            }
            Some(v) => v,
            None => {
                #[cfg(windows)]
                {
                    "npipe:////./pipe/docker_engine".to_string()
                }
                #[cfg(not(windows))]
                {
                let uid = unsafe { libc::getuid() };
                let podman = format!("/run/user/{uid}/podman/podman.sock");
                let home = std::env::var("HOME").unwrap_or_default();
                // Docker Desktop and OrbStack keep their sockets in
                // the user's home on macOS.
                let mac_sockets = [
                    format!("{home}/.docker/run/docker.sock"),
                    format!("{home}/.orbstack/run/docker.sock"),
                ];
                let mac_socket = if cfg!(target_os = "macos") && !home.is_empty() {
                    mac_sockets
                        .iter()
                        .find(|p| std::path::Path::new(p).exists())
                } else {
                    None
                };
                if let Some(socket) = mac_socket {
                    format!("unix://{socket}")
                } else if std::path::Path::new("/var/run/docker.sock").exists() {
                    format!("unix:///var/run/docker.sock")
                } else if std::path::Path::new(&podman).exists() {
                    format!("unix://{podman}")
                } else {
                    "unix:///var/run/docker.sock".to_string()
                }
                }
            }
        };
        let endpoint = match parse_docker_host(&host) {
            Ok(endpoint) => Some(endpoint),
            Err(err) => {
                // Go exits on an invalid DOCKER_HOST/DOCKER_TIMEOUT
                // instead of silently reporting no containers.
                log::error!("{err}");
                std::process::exit(1);
            }
        };
        let timeout = match get_env("DOCKER_TIMEOUT") {
            Some(raw) => match parse_docker_timeout(&raw) {
                Ok(timeout) => {
                    log::info!("DOCKER_TIMEOUT timeout={timeout:?}");
                    timeout
                }
                Err(err) => {
                    log::error!("{err}");
                    std::process::exit(1);
                }
            },
            None => Duration::from_millis(2100),
        };
        let exclude = get_env("EXCLUDE_CONTAINERS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let name_template = match get_env("CONTAINER_NAME_LABEL") {
            Some(value) if !value.trim().is_empty() => {
                match parse_container_name_template(&value) {
                    Ok(template) => {
                        log::info!("CONTAINER_NAME_LABEL template={value}");
                        Some(template)
                    }
                    Err(err) => {
                        log::error!("Ignoring invalid CONTAINER_NAME_LABEL value={value} err={err}");
                        None
                    }
                }
            }
            _ => None,
        };
        Self {
            endpoint,
            timeout,
            is_podman: false,
            is_windows: false,
            exclude,
            prev: HashMap::new(),
            cache: HashMap::new(),
            image_updates_disabled: get_env("DOCKER_IMAGE_CHECK")
                .map(|v| v == "false")
                .unwrap_or(false),
            image_updates: Default::default(),
            image_updates_running: Default::default(),
            include_stopped: {
                let enabled = get_env("DOCKER_STOPPED_CONTAINERS")
                    .map(|v| v == "true")
                    .unwrap_or(false);
                if enabled {
                    log::info!("DOCKER_STOPPED_CONTAINERS enabled=true");
                }
                enabled
            },
            last_block_io: HashMap::new(),
            has_block_io: false,
            name_template,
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
            let client = http_client();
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
        let resp = docker_request(&endpoint, self.timeout, path).await?;
        if let Some(server) = resp.headers.get("server") {
            if server.starts_with("Libpod") {
                self.is_podman = true;
            }
            self.is_windows = server.contains("windows");
        }
        Ok(resp)
    }
}

async fn docker_request(
    endpoint: &Endpoint,
    timeout: Duration,
    path: &str,
) -> Result<HttpResponse, String> {
    let endpoint = endpoint.clone();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Docker-Client/\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    let fut = async move {
        let raw = transport_request(&endpoint, &request).await?;
        Ok::<Vec<u8>, std::io::Error>(raw)
    };
    let raw = if timeout.is_zero() {
        fut.await.map_err(|e| e.to_string())?
    } else {
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| "docker request timed out".to_string())?
            .map_err(|e| e.to_string())?
    };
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
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

impl DockerManager {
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

    pub async fn collect(&mut self, cache_time_ms: u16) -> Option<Vec<ContainerStats>> {
        if self.endpoint.is_none() {
            return None;
        }
        let list_path = if self.include_stopped {
            "/containers/json?all=1"
        } else {
            "/containers/json"
        };
        let resp = match self.request(list_path).await {
            Ok(r) if r.status == 200 => r,
            _ => return None,
        };
        let containers: Vec<ApiContainer> = match serde_json::from_slice(&resp.body) {
            Ok(c) => c,
            Err(_) => return None,
        };
        let images: Vec<String> = containers.iter().map(|c| c.image.clone()).collect();
        self.refresh_image_updates(&images);
        let mut stats_by_index: HashMap<usize, ApiStats> = HashMap::new();
        if let Some(endpoint) = self.endpoint.clone() {
            use futures_util::StreamExt;
            let timeout = self.timeout;
            let ids: Vec<(usize, String)> = containers
                .iter()
                .enumerate()
                .filter(|(_, ctr)| ctr.id.len() >= 12)
                .filter(|(_, ctr)| !(self.include_stopped && ctr.state != "running"))
                .filter(|(_, ctr)| {
                    let raw_name = ctr
                        .names
                        .first()
                        .map(|n| n.strip_prefix('/').unwrap_or(n))
                        .unwrap_or(&ctr.id[..12]);
                    !self.is_excluded(raw_name)
                })
                .map(|(index, ctr)| (index, ctr.id[..12].to_string()))
                .collect();
            let fetched: Vec<(usize, ApiStats)> = futures_util::stream::iter(ids)
                .map(|(index, id)| {
                    let endpoint = endpoint.clone();
                    async move {
                        let path = format!("/containers/{id}/stats?stream=0&one-shot=1");
                        let resp = docker_request(&endpoint, timeout, &path).await.ok()?;
                        if resp.status != 200 {
                            return None;
                        }
                        let api: ApiStats = serde_json::from_slice(&resp.body).ok()?;
                        Some((index, api))
                    }
                })
                .buffer_unordered(8)
                .filter_map(|item| async move { item })
                .collect()
                .await;
            stats_by_index = fetched.into_iter().collect();
        }
        let name_inputs: Vec<(String, Option<&HashMap<String, String>>, bool)> = containers
            .iter()
            .map(|ctr| {
                let raw_name = ctr
                    .names
                    .first()
                    .map(|n| n.strip_prefix('/').unwrap_or(n).to_string())
                    .unwrap_or_else(|| ctr.id[..12.min(ctr.id.len())].to_string());
                let excluded = self.is_excluded(&raw_name);
                (raw_name, ctr.labels.as_ref(), excluded)
            })
            .collect();
        let resolved_names =
            resolve_container_names(self.name_template.as_ref(), &name_inputs);
        let mut out = Vec::new();
        let mut valid = std::collections::HashSet::new();
        let now = Instant::now();
        for (index, ctr) in containers.into_iter().enumerate() {
            if ctr.id.len() < 12 {
                continue;
            }
            let id = ctr.id[..12].to_string();
            let raw_name = ctr
                .names
                .first()
                .map(|n| n.strip_prefix('/').unwrap_or(n).to_string())
                .unwrap_or_else(|| id.clone());
            if self.is_excluded(&raw_name) {
                log::debug!("Excluding container name={raw_name}");
                continue;
            }
            valid.insert(id.clone());
            if ctr.status.contains("second") {
                self.cache.remove(&id);
                for prev in self.prev.values_mut() {
                    prev.remove(&id);
                }
                for samples in self.last_block_io.values_mut() {
                    samples.remove(&id);
                }
            }
            let name = resolved_names[index].clone();
            let (status_text, health) = parse_docker_status(&ctr.status);
            if self.include_stopped && ctr.state != "running" {
                let ports = self
                    .cache
                    .get(&id)
                    .map(|prev| prev.ports.clone())
                    .unwrap_or_default();
                let item = ContainerStats {
                    name,
                    cpu: 0.0,
                    mem: 0.0,
                    network_sent: 0.0,
                    network_recv: 0.0,
                    bandwidth: [0, 0],
                    health: 0,
                    status: status_text,
                    id: id.clone(),
                    update_available: self.cached_image_update(&ctr.image),
                    image: ctr.image,
                    ports,
                    stack: stack_name(ctr.labels.as_ref()),
                    disk_io: None,
                };
                self.cache.insert(id, item.clone());
                out.push(item);
                continue;
            }
            let Some(api) = stats_by_index.remove(&index) else {
                continue;
            };
            let prev_ref = self.prev.entry(cache_time_ms).or_default();
            let prev = prev_ref.get(&id).cloned().unwrap_or_default();
            let cpu_container = api.cpu_stats.cpu_usage.total_usage;
            let cpu_system = api.cpu_stats.system_cpu_usage;
            let read_nanos = parse_rfc3339_nanos(&api.read).unwrap_or(0);
            let elapsed_ns = if prev.read_nanos > 0 && read_nanos > prev.read_nanos {
                (read_nanos - prev.read_nanos) as u64
            } else {
                prev.read
                    .map(|t| now.duration_since(t).as_nanos() as u64)
                    .unwrap_or(0)
            };
            let mut cpu_pct = if self.is_windows {
                cpu_pct_windows(prev.cpu_container, cpu_container, elapsed_ns, api.num_procs)
            } else if self.is_podman && api.cpu_stats.online_cpus > 0 {
                cpu_pct_podman(
                    prev.cpu_container,
                    cpu_container,
                    elapsed_ns,
                    api.cpu_stats.online_cpus,
                )
            } else {
                cpu_pct_linux(prev.cpu_container, prev.cpu_system, cpu_container, cpu_system)
            };
            let Some(mem_usage) = calculate_memory_usage(&api, self.is_windows) else {
                // Bad memory stats: Go's retry recreates the entry and
                // it is reported zeroed; previous CPU values are not
                // stored. Keep the container, zero the sample.
                log::error!("{name} - bad memory stats");
                let item = ContainerStats {
                    name,
                    cpu: 0.0,
                    mem: 0.0,
                    network_sent: 0.0,
                    network_recv: 0.0,
                    bandwidth: [0, 0],
                    health: health,
                    status: status_text,
                    id: id.clone(),
                    update_available: self.cached_image_update(&ctr.image),
                    image: ctr.image,
                    ports: String::new(),
                    stack: stack_name(ctr.labels.as_ref()),
                    disk_io: None,
                };
                self.cache.insert(id, item.clone());
                out.push(item);
                continue;
            };
            if cpu_pct > 100.0 {
                // Go stores the CPU baseline, retries, and reports the
                // container with 0% CPU and valid memory/network.
                log::error!("{name} cpu pct greater than 100: {cpu_pct}");
                cpu_pct = 0.0;
            }
            let disk_io = self.calculate_block_io_rates(
                &id,
                api.blkio_stats.as_ref(),
                cache_time_ms,
                read_nanos,
            );
            let total_sent: u64 = api.networks.values().map(|n| n.tx_bytes).sum();
            let total_recv: u64 = api.networks.values().map(|n| n.rx_bytes).sum();
            let (sent_rate, recv_rate) = if let Some(prev_read) = prev.net_at {
                let elapsed_ms = now.duration_since(prev_read).as_millis() as u64;
                if elapsed_ms > 0 {
                    let ds = total_sent.saturating_sub(prev.net_sent);
                    let dr = total_recv.saturating_sub(prev.net_recv);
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
            // prev_ref borrow ended above; re-acquire to store.
            self.prev.entry(cache_time_ms).or_default().insert(
                id.clone(),
                PrevContainer {
                    cpu_container,
                    cpu_system,
                    read: Some(now),
                    read_nanos,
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
                stack: stack_name(ctr.labels.as_ref()),
                disk_io,
            };
            self.cache.insert(id, item.clone());
            out.push(item);
        }
        self.cache.retain(|id, _| valid.contains(id));
        if let Some(prev) = self.prev.get_mut(&cache_time_ms) {
            prev.retain(|id, _| valid.contains(id));
        }
        for samples in self.last_block_io.values_mut() {
            samples.retain(|id, _| valid.contains(id));
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Some(out)
    }

    fn is_excluded(&self, name: &str) -> bool {
        self.exclude.iter().any(|p| wildcard_match(p, name))
    }

    fn calculate_block_io_rates(
        &mut self,
        container_id: &str,
        blkio_stats: Option<&BlkioStats>,
        cache_time_ms: u16,
        read_nanos: i128,
    ) -> Option<[u64; 2]> {
        let blkio_stats = blkio_stats?;
        let samples = self.last_block_io.entry(cache_time_ms).or_default();
        let previous = samples.get(container_id).copied();
        let Some(entries) = &blkio_stats.io_service_bytes_recursive else {
            if previous.map(|p| p.bytes).unwrap_or([0, 0]) == [0, 0] {
                samples.insert(
                    container_id.to_string(),
                    BlockIoSample {
                        bytes: [0, 0],
                        time_nanos: read_nanos,
                    },
                );
            }
            if !self.has_block_io {
                return None;
            }
            return Some([0, 0]);
        };
        self.has_block_io = true;
        let mut current = BlockIoSample {
            bytes: [0, 0],
            time_nanos: read_nanos,
        };
        for entry in entries {
            if entry.op.eq_ignore_ascii_case("read") {
                current.bytes[0] += entry.value;
            } else if entry.op.eq_ignore_ascii_case("write") {
                current.bytes[1] += entry.value;
            }
        }
        samples.insert(container_id.to_string(), current);
        let mut rates = [0u64; 2];
        if let Some(previous) = previous {
            let elapsed = (read_nanos - previous.time_nanos) as f64 / 1e9;
            if elapsed > 0.0 {
                for i in 0..2 {
                    if current.bytes[i] > previous.bytes[i] {
                        rates[i] = ((current.bytes[i] - previous.bytes[i]) as f64 / elapsed) as u64;
                    }
                }
            }
        }
        Some(rates)
    }

    async fn ensure_not_excluded(&mut self, id: &str) -> Result<(), String> {
        if self.exclude.is_empty() {
            return Ok(());
        }
        let resp = self.request(&format!("/containers/{id}/json")).await?;
        if resp.status != 200 {
            return Err("container not found".to_string());
        }
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|_| "container not found".to_string())?;
        match inspect_name(&value) {
            Some(name) if !self.is_excluded(&name) => Ok(()),
            _ => Err("container not found".to_string()),
        }
    }

    pub async fn get_logs(&mut self, id: &str) -> Result<String, String> {
        if self.endpoint.is_none() {
            return Ok(String::new());
        }
        if !valid_container_id(id) {
            return Err("invalid container id".to_string());
        }
        self.ensure_not_excluded(id).await?;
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
        if self.endpoint.is_none() {
            return Ok(String::new());
        }
        if !valid_container_id(id) {
            return Err("invalid container id".to_string());
        }
        let resp = self.request(&format!("/containers/{id}/json")).await?;
        if resp.status != 200 {
            return Err(format!("container info request failed: {}", resp.status));
        }
        let mut value: serde_json::Value =
            serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
        if !self.exclude.is_empty() {
            match inspect_name(&value) {
                Some(name) if !self.is_excluded(&name) => {}
                _ => return Err("container not found".to_string()),
            }
        }
        if let Some(config) = value.get_mut("Config").and_then(|v| v.as_object_mut()) {
            config.remove("Env");
        }
        serde_json::to_string(&value).map_err(|e| e.to_string())
    }
}

fn cpu_pct_linux(prev_container: u64, prev_system: u64, container: u64, system: u64) -> f64 {
    if container < prev_container || system < prev_system {
        return 0.0;
    }
    let system_delta = system - prev_system;
    if system_delta == 0 || prev_container == 0 {
        return 0.0;
    }
    (container - prev_container) as f64 / system_delta as f64 * 100.0
}

fn cpu_pct_podman(prev_container: u64, container: u64, elapsed_ns: u64, online_cpus: u32) -> f64 {
    if prev_container == 0 || online_cpus == 0 || container < prev_container {
        return 0.0;
    }
    let capacity = elapsed_ns.saturating_mul(online_cpus as u64);
    if capacity == 0 {
        return 0.0;
    }
    (container - prev_container) as f64 / capacity as f64 * 100.0
}

/// Windows counters are in 100ns intervals, scaled by processor count.
fn cpu_pct_windows(prev_container: u64, container: u64, elapsed_ns: u64, num_procs: u32) -> f64 {
    if container < prev_container {
        return 0.0;
    }
    let poss_intervals = (elapsed_ns / 100).saturating_mul(num_procs as u64);
    if poss_intervals == 0 {
        return 0.0;
    }
    (container - prev_container) as f64 / poss_intervals as f64 * 100.0
}

fn calculate_memory_usage(api: &ApiStats, is_windows: bool) -> Option<u64> {
    if is_windows {
        return Some(api.memory_stats.private_working_set);
    }
    let cache = if api.memory_stats.stats.inactive_file > 0 {
        api.memory_stats.stats.inactive_file
    } else {
        api.memory_stats.stats.cache
    };
    let used = api.memory_stats.usage.saturating_sub(cache);
    if used == 0 || used > 100 * 1024 * 1024 * 1024 * 1024 {
        return None;
    }
    Some(used)
}

fn inspect_name(value: &serde_json::Value) -> Option<String> {
    let name = value.get("Name")?.as_str()?.trim_start_matches('/');
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn stack_name(labels: Option<&HashMap<String, String>>) -> String {
    let Some(labels) = labels else {
        return String::new();
    };
    if let Some(stack) = labels.get("com.docker.stack.namespace") {
        if !stack.is_empty() {
            return stack.clone();
        }
    }
    labels
        .get("com.docker.compose.project")
        .cloned()
        .unwrap_or_default()
}

fn parse_rfc3339_nanos(value: &str) -> Option<i128> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |start: usize, len: usize| -> Option<i64> {
        let part = value.get(start..start + len)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year = num(0, 4)?;
    let month = num(5, 2)?;
    let day = num(8, 2)?;
    let hour = num(11, 2)?;
    let minute = num(14, 2)?;
    let second = num(17, 2)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut pos = 19;
    let mut nanos: i128 = 0;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        while bytes.get(pos).map(|b| b.is_ascii_digit()).unwrap_or(false) {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        let frac = &value[start..pos.min(start + 9)];
        let mut scaled: i128 = frac.parse().ok()?;
        for _ in frac.len()..9 {
            scaled *= 10;
        }
        nanos = scaled;
    }
    let offset_seconds: i64 = match bytes.get(pos) {
        Some(b'Z') | Some(b'z') => {
            if pos + 1 != bytes.len() {
                return None;
            }
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                return None;
            }
            let oh = num(pos + 1, 2)?;
            let om = num(pos + 4, 2)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let total = oh * 3600 + om * 60;
            if *sign == b'-' {
                -total
            } else {
                total
            }
        }
        _ => return None,
    };
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    Some(seconds as i128 * 1_000_000_000 + nanos)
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

async fn manifest_request(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<reqwest::Response, String> {
    let mut request = client.head(url).timeout(Duration::from_secs(10)).header(
        "Accept",
        "application/vnd.docker.distribution.manifest.list.v2+json, \
             application/vnd.docker.distribution.manifest.v2+json, \
             application/vnd.oci.image.manifest.v1+json, \
             application/vnd.oci.image.index.v1+json",
    );
    if !token.is_empty() {
        request = request.bearer_auth(token);
    }
    request.send().await.map_err(|e| e.to_string())
}

fn parse_bearer_challenge(header: &str) -> Option<HashMap<String, String>> {
    let header = header.trim();
    if header.len() < 6 || !header.as_bytes()[..6].eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let Some(rest) = header.get(6..) else {
        return None;
    };
    let mut rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    let mut params = HashMap::new();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        if eq == 0 {
            break;
        }
        let key = rest[..eq].trim().to_ascii_lowercase();
        rest = rest[eq + 1..].trim();
        let value;
        if let Some(quoted) = rest.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => {
                    value = quoted[..end].to_string();
                    rest = quoted[end + 1..].trim();
                }
                None => {
                    value = quoted.to_string();
                    rest = "";
                }
            }
        } else {
            match rest.find(',') {
                Some(comma) => {
                    value = rest[..comma].trim().to_string();
                    rest = rest[comma + 1..].trim();
                }
                None => {
                    value = rest.trim().to_string();
                    rest = "";
                }
            }
        }
        params.insert(key, value);
        rest = rest.strip_prefix(',').unwrap_or(rest).trim();
    }
    Some(params)
}

fn bearer_challenge_auth_url(header: &str) -> Result<String, String> {
    let params = parse_bearer_challenge(header).ok_or_else(|| "no bearer challenge".to_string())?;
    let realm = params.get("realm").map(|v| v.as_str()).unwrap_or("");
    if realm.is_empty() {
        return Err("bearer challenge missing realm".to_string());
    }
    let mut auth_url =
        url::Url::parse(realm).map_err(|e| format!("parse bearer challenge realm: {e}"))?;
    if auth_url.scheme() != "https" || auth_url.host_str().unwrap_or("").is_empty() {
        return Err(format!(
            "bearer challenge realm {realm:?} is not an https URL"
        ));
    }
    let existing: Vec<String> = auth_url
        .query_pairs()
        .map(|(k, _)| k.into_owned())
        .collect();
    for key in ["service", "scope"] {
        if let Some(value) = params.get(key) {
            if !value.is_empty() && !existing.iter().any(|k| k == key) {
                auth_url.query_pairs_mut().append_pair(key, value);
            }
        }
    }
    Ok(auth_url.to_string())
}

async fn bearer_token_from_challenge(
    client: &reqwest::Client,
    header: &str,
) -> Result<String, String> {
    let auth_url = bearer_challenge_auth_url(header)?;
    let resp = client
        .get(&auth_url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("registry auth request failed: {}", resp.status()));
    }
    let value: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let token = value
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let token = if token.is_empty() {
        value
            .get("access_token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
    } else {
        token
    };
    if token.is_empty() {
        return Err("registry auth response contained no token".to_string());
    }
    Ok(token.to_string())
}

async fn registry_digest(client: &reqwest::Client, image: &ImageRef) -> Result<String, String> {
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
    let mut resp = manifest_request(client, &url, &token).await?;
    if resp.status().as_u16() == 401 && token.is_empty() {
        let challenge = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if let Ok(challenge_token) = bearer_token_from_challenge(client, &challenge).await {
            if !challenge_token.is_empty() {
                resp = manifest_request(client, &url, &challenge_token).await?;
            }
        }
    }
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
        let raw = transport_request(&endpoint, &request).await?;
        Ok::<Vec<u8>, std::io::Error>(raw)
    };
    let raw = if timeout.is_zero() {
        fut.await.map_err(|e| e.to_string())?
    } else {
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| "docker request timed out".to_string())?
            .map_err(|e| e.to_string())?
    };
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

#[cfg(test)]
mod docker_v022_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn test_manager(endpoint: Option<Endpoint>) -> DockerManager {
        DockerManager {
            endpoint,
            timeout: Duration::from_secs(5),
            is_podman: false,
            is_windows: false,
            exclude: Vec::new(),
            prev: HashMap::new(),
            cache: HashMap::new(),
            image_updates_disabled: true,
            image_updates: Default::default(),
            image_updates_running: Default::default(),
            include_stopped: false,
            last_block_io: HashMap::new(),
            has_block_io: false,
            name_template: None,
        }
    }

    fn blkio(entries: Option<Vec<(&str, u64)>>) -> Option<BlkioStats> {
        Some(BlkioStats {
            io_service_bytes_recursive: entries.map(|list| {
                list.into_iter()
                    .map(|(op, value)| BlkioStatEntry {
                        op: op.to_string(),
                        value,
                    })
                    .collect()
            }),
        })
    }

    fn rw(read: u64, write: u64) -> Option<BlkioStats> {
        blkio(Some(vec![("read", read), ("write", write)]))
    }

    const SEC: i128 = 1_000_000_000;

    #[test]
    fn block_io_rates() {
        let mut dm = test_manager(None);
        let null = blkio(None);
        assert_eq!(dm.calculate_block_io_rates("c", None, 1000, 0), None);
        assert_eq!(
            dm.calculate_block_io_rates("c", null.as_ref(), 1000, SEC),
            None
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", null.as_ref(), 1000, 3600 * SEC),
            None
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", rw(1000, 2000).as_ref(), 1000, 3601 * SEC),
            Some([1000, 2000])
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", rw(3500, 7000).as_ref(), 1000, 3601 * SEC + SEC / 2),
            Some([5000, 10000])
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", rw(100, 9000).as_ref(), 1000, 3603 * SEC),
            Some([0, 1333])
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", None, 1000, 3604 * SEC),
            None
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", null.as_ref(), 1000, 3605 * SEC),
            Some([0, 0])
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", rw(500, 9800).as_ref(), 1000, 3607 * SEC),
            Some([100, 200])
        );
        assert_eq!(
            dm.calculate_block_io_rates("other", null.as_ref(), 1000, 3607 * SEC),
            Some([0, 0])
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", rw(500, 9800).as_ref(), 60000, 3608 * SEC),
            Some([0, 0])
        );
        assert_eq!(
            dm.calculate_block_io_rates("c", rw(500, 9800).as_ref(), 1000, 3607 * SEC),
            Some([0, 0])
        );
    }

    #[test]
    fn block_io_sums_devices() {
        let mut dm = test_manager(None);
        let empty = blkio(Some(Vec::new()));
        assert_eq!(
            dm.calculate_block_io_rates("c", empty.as_ref(), 1000, 0),
            Some([0, 0])
        );
        let entries = blkio(Some(vec![
            ("Read", 1),
            ("Write", 10),
            ("Total", 11),
            ("read", 2),
            ("write", 20),
            ("", 5),
        ]));
        assert_eq!(
            dm.calculate_block_io_rates("c", entries.as_ref(), 1000, SEC),
            Some([3, 30])
        );
    }

    #[test]
    fn stack_name_precedence() {
        let mut labels = HashMap::new();
        labels.insert(
            "com.docker.stack.namespace".to_string(),
            "swarm".to_string(),
        );
        labels.insert(
            "com.docker.compose.project".to_string(),
            "compose".to_string(),
        );
        assert_eq!(stack_name(Some(&labels)), "swarm");
        labels.remove("com.docker.stack.namespace");
        assert_eq!(stack_name(Some(&labels)), "compose");
        labels.clear();
        assert_eq!(stack_name(Some(&labels)), "");
        assert_eq!(stack_name(None), "");
    }

    #[test]
    fn rfc3339_parsing() {
        assert_eq!(parse_rfc3339_nanos("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_nanos("1970-01-01T00:00:01.5Z"),
            Some(1_500_000_000)
        );
        assert_eq!(parse_rfc3339_nanos("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_rfc3339_nanos("1969-12-31T19:00:00-05:00"), Some(0));
        let a = parse_rfc3339_nanos("2026-12-30T12:00:00.123456789Z").unwrap();
        let b = parse_rfc3339_nanos("2026-12-30T12:00:02.123456789Z").unwrap();
        assert_eq!(b - a, 2 * SEC);
        assert_eq!(parse_rfc3339_nanos(""), None);
        assert_eq!(parse_rfc3339_nanos("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_nanos("2026-12-30 12:00:00Z"), None);
    }

    #[test]
    fn bearer_challenge_parsing() {
        let params = parse_bearer_challenge(
            "Bearer realm=\"https://codeberg.org/v2/token\",service=\"container_registry\",scope=\"repository:forgejo/forgejo:pull\"",
        )
        .unwrap();
        assert_eq!(params["realm"], "https://codeberg.org/v2/token");
        assert_eq!(params["service"], "container_registry");
        assert_eq!(params["scope"], "repository:forgejo/forgejo:pull");
        let params =
            parse_bearer_challenge("bearer realm=https://example.com/token , service=registry")
                .unwrap();
        assert_eq!(params["realm"], "https://example.com/token");
        assert_eq!(params["service"], "registry");
        let params = parse_bearer_challenge(
            "Bearer realm=\"https://example.com/token\",scope=\"repository:a:pull,push\"",
        )
        .unwrap();
        assert_eq!(params["scope"], "repository:a:pull,push");
        assert!(parse_bearer_challenge("Basic realm=\"registry\"").is_none());
        assert!(parse_bearer_challenge("Bearer").is_none());
        assert!(parse_bearer_challenge("").is_none());
    }

    #[test]
    fn bearer_challenge_auth_urls() {
        assert_eq!(
            bearer_challenge_auth_url(
                "Bearer realm=\"https://codeberg.org/v2/token\",service=\"container_registry\",scope=\"repository:forgejo/forgejo:pull\""
            )
            .unwrap(),
            "https://codeberg.org/v2/token?service=container_registry&scope=repository%3Aforgejo%2Fforgejo%3Apull"
        );
        assert_eq!(
            bearer_challenge_auth_url(
                "Bearer realm=\"https://example.com/token?service=keep\",service=\"other\",scope=\"repository:a:pull\""
            )
            .unwrap(),
            "https://example.com/token?service=keep&scope=repository%3Aa%3Apull"
        );
        assert!(bearer_challenge_auth_url(
            "Bearer realm=\"http://169.254.169.254/latest/meta-data/\",service=\"registry\""
        )
        .is_err());
        assert!(bearer_challenge_auth_url("Bearer realm=\"/v2/token\"").is_err());
        assert!(bearer_challenge_auth_url("Bearer service=\"registry\"").is_err());
        assert!(bearer_challenge_auth_url("Basic realm=\"registry\"").is_err());
    }

    #[derive(Default)]
    struct FakeDocker {
        list_all: String,
        list_running: String,
        written: u64,
        paths: Vec<String>,
    }

    fn fake_docker(state: Arc<Mutex<FakeDocker>>) -> Endpoint {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                let body = {
                    let mut fake = state.lock().unwrap();
                    fake.paths.push(path.clone());
                    if path.starts_with("/containers/json") {
                        if path.contains("all=1") {
                            fake.list_all.clone()
                        } else {
                            fake.list_running.clone()
                        }
                    } else if path.contains("/stats") {
                        fake.written += 5000;
                        format!(
                            "{{\"read\":\"2026-01-01T00:00:{:02}Z\",\"memory_stats\":{{\"usage\":1048576}},\"blkio_stats\":{{\"io_service_bytes_recursive\":[{{\"op\":\"write\",\"value\":{}}}]}}}}",
                            fake.written / 1000,
                            fake.written
                        )
                    } else if path.contains("/logs") {
                        "hello logs".to_string()
                    } else if path.contains("aaaaaaaaaaaa") {
                        "{\"Name\":\"/hidden-one\",\"Config\":{\"Env\":[\"A=B\"]}}".to_string()
                    } else {
                        "{\"Name\":\"/visible-one\",\"Config\":{\"Env\":[\"A=B\"]}}".to_string()
                    }
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Endpoint::Tcp(addr)
    }

    #[tokio::test]
    async fn collect_stopped_stack_and_disk_io() {
        let state = Arc::new(Mutex::new(FakeDocker {
            list_all: "[
                {\"Id\":\"aaaaaaaaaaaa1111\",\"Names\":[\"/web\"],\"Image\":\"web:1\",\"State\":\"running\",\"Status\":\"Up 3 days\",\"Labels\":{\"com.docker.compose.project\":\"shop\"}},
                {\"Id\":\"bbbbbbbbbbbb2222\",\"Names\":[\"/worker\"],\"Image\":\"worker:1\",\"State\":\"exited\",\"Status\":\"Exited (1) 2 hours ago\",\"Labels\":{\"com.docker.compose.project\":\"shop\"}},
                {\"Id\":\"cccccccccccc3333\",\"Names\":[\"/db\"],\"Image\":\"db:1\",\"State\":\"paused\",\"Status\":\"Up 2 hours (Paused)\",\"Labels\":{\"com.docker.stack.namespace\":\"swarmy\",\"com.docker.compose.project\":\"shop\"}}
            ]"
            .to_string(),
            list_running: "[]".to_string(),
            ..Default::default()
        }));
        let mut dm = test_manager(Some(fake_docker(state.clone())));
        dm.include_stopped = true;
        let stats = dm.collect(1000).await.unwrap();
        assert_eq!(stats.len(), 3);
        let by_name: HashMap<&str, &ContainerStats> =
            stats.iter().map(|s| (s.name.as_str(), s)).collect();
        assert_eq!(by_name["web"].stack, "shop");
        assert_eq!(by_name["web"].disk_io, Some([0, 0]));
        assert_eq!(by_name["worker"].stack, "shop");
        assert_eq!(by_name["worker"].status, "Exited (1) 2 hours ago");
        assert_eq!(by_name["worker"].health, 0);
        assert_eq!(by_name["worker"].cpu, 0.0);
        assert_eq!(by_name["worker"].mem, 0.0);
        assert_eq!(by_name["worker"].bandwidth, [0, 0]);
        assert_eq!(by_name["worker"].disk_io, None);
        assert_eq!(by_name["db"].stack, "swarmy");
        assert_eq!(by_name["db"].disk_io, None);
        let paths = state.lock().unwrap().paths.clone();
        assert_eq!(paths[0], "/containers/json?all=1");
        assert_eq!(paths.iter().filter(|p| p.contains("/stats")).count(), 1);
        assert!(paths[1].contains("aaaaaaaaaaaa"));
        let stats = dm.collect(1000).await.unwrap();
        let web = stats.iter().find(|s| s.name == "web").unwrap();
        assert_eq!(web.disk_io, Some([0, 1000]));
        state.lock().unwrap().list_all = "[]".to_string();
        let stats = dm.collect(1000).await.unwrap();
        assert!(stats.is_empty());
        assert!(dm.last_block_io[&1000].is_empty());
    }

    #[tokio::test]
    async fn collect_default_lists_running_only() {
        let state = Arc::new(Mutex::new(FakeDocker {
            list_all: "[]".to_string(),
            list_running: "[{\"Id\":\"aaaaaaaaaaaa1111\",\"Names\":[\"/web\"],\"Image\":\"web:1\",\"State\":\"running\",\"Status\":\"Up 3 days\"}]".to_string(),
            ..Default::default()
        }));
        let mut dm = test_manager(Some(fake_docker(state.clone())));
        let stats = dm.collect(1000).await.unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].stack, "");
        assert_eq!(state.lock().unwrap().paths[0], "/containers/json");
    }

    #[tokio::test]
    async fn logs_and_info_refuse_excluded_containers() {
        let state = Arc::new(Mutex::new(FakeDocker::default()));
        let mut dm = test_manager(Some(fake_docker(state)));
        dm.exclude = vec!["hidden*".to_string()];
        assert_eq!(
            dm.get_logs("aaaaaaaaaaaa").await.unwrap_err(),
            "container not found"
        );
        assert_eq!(
            dm.get_info("aaaaaaaaaaaa").await.unwrap_err(),
            "container not found"
        );
        assert_eq!(dm.get_logs("bbbbbbbbbbbb").await.unwrap(), "hello logs");
        let info = dm.get_info("bbbbbbbbbbbb").await.unwrap();
        assert!(info.contains("visible-one"));
        assert!(!info.contains("Env"));
    }

    #[test]
    fn container_name_label_plain_key_and_template() {
        let labels: HashMap<String, String> = [
            ("coolify.projectName".to_string(), "myproj".to_string()),
            ("coolify.serviceName".to_string(), "web".to_string()),
        ]
        .into_iter()
        .collect();
        let plain = parse_container_name_template("coolify.serviceName").unwrap();
        assert_eq!(plain.render(&labels).as_deref(), Some("web"));
        let tmpl =
            parse_container_name_template("${coolify.projectName} - ${coolify.serviceName}")
                .unwrap();
        assert_eq!(tmpl.render(&labels).as_deref(), Some("myproj - web"));
        let escaped = parse_container_name_template("cost $$5 ${coolify.serviceName}").unwrap();
        assert_eq!(escaped.render(&labels).as_deref(), Some("cost $5 web"));
        // Missing label: no partial name.
        let missing = parse_container_name_template("${coolify.serviceName}-${nope}").unwrap();
        assert_eq!(missing.render(&labels), None);
        // Invalid templates are rejected, like Go.
        assert!(parse_container_name_template("${unterminated").is_err());
        assert!(parse_container_name_template("${}").is_err());
        assert!(parse_container_name_template("$plain").is_err());
    }

    #[test]
    fn container_name_label_collisions_revert_to_docker_names() {
        let tmpl = parse_container_name_template("coolify.serviceName").unwrap();
        let labels_a: HashMap<String, String> =
            [("coolify.serviceName".to_string(), "web".to_string())]
                .into_iter()
                .collect();
        let labels_b = labels_a.clone();
        let labels_c: HashMap<String, String> =
            [("coolify.serviceName".to_string(), "api".to_string())]
                .into_iter()
                .collect();
        let inputs = vec![
            ("web-1".to_string(), Some(&labels_a), false),
            ("web-2".to_string(), Some(&labels_b), false),
            ("api-1".to_string(), Some(&labels_c), false),
            ("hidden".to_string(), Some(&labels_c), true),
        ];
        let names = resolve_container_names(Some(&tmpl), &inputs);
        assert_eq!(names, vec!["web-1", "web-2", "api", "hidden"]);
    }

    #[test]
    fn docker_host_and_timeout_parsing() {
        assert!(matches!(
            parse_docker_host("unix:///var/run/docker.sock"),
            Ok(Endpoint::Unix(_))
        ));
        assert!(matches!(
            parse_docker_host("tcp://host:2375"),
            Ok(Endpoint::Tcp(_))
        ));
        match parse_docker_host("https://host.example:2376/path") {
            Ok(Endpoint::TlsTcp(addr, name)) => {
                assert_eq!(addr, "host.example:2376");
                assert_eq!(name, "host.example");
            }
            other => panic!("expected TLS endpoint, got {other:?}"),
        }
        assert!(parse_docker_host("bogus://host").is_err());
        assert!(parse_docker_host("host:2375").is_err());
        assert!(parse_docker_host("tcp://").is_err());
        assert_eq!(parse_docker_timeout("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_docker_timeout("-5s").unwrap(), Duration::ZERO);
        assert_eq!(
            parse_docker_timeout("3s").unwrap(),
            Duration::from_secs(3)
        );
        assert!(parse_docker_timeout("bogus").is_err());
    }

    #[test]
    fn container_cpu_and_memory_formulas() {
        assert_eq!(cpu_pct_linux(100, 1000, 200, 2000), 10.0);
        assert_eq!(cpu_pct_linux(200, 1000, 100, 2000), 0.0);
        assert_eq!(cpu_pct_podman(0, 100, 1_000_000_000, 4), 0.0);
        assert_eq!(cpu_pct_podman(100, 100 + 2_000_000_000, 1_000_000_000, 4), 50.0);
        // Windows: 1s elapsed, 4 procs -> 40M 100ns intervals; using
        // 20M is 50%.
        assert_eq!(cpu_pct_windows(100, 100 + 20_000_000, 1_000_000_000, 4), 50.0);
        assert_eq!(cpu_pct_windows(200, 100, 1_000_000_000, 4), 0.0);
        let mut api = ApiStats::default();
        api.memory_stats.usage = 1000;
        api.memory_stats.stats.inactive_file = 400;
        assert_eq!(calculate_memory_usage(&api, false), Some(600));
        api.memory_stats.usage = 400;
        assert_eq!(calculate_memory_usage(&api, false), None);
        api.memory_stats.usage = 200 * 1024 * 1024 * 1024 * 1024;
        assert_eq!(calculate_memory_usage(&api, false), None);
        api.memory_stats.private_working_set = 12345;
        assert_eq!(calculate_memory_usage(&api, true), Some(12345));
    }
}
