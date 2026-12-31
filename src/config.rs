use std::env;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Look up an environment variable with the `BESZEL_AGENT_` prefix first,
/// falling back to the unprefixed key. Matches the Go agent's `utils.GetEnv`.
pub fn get_env(key: &str) -> Option<String> {
    env::var(format!("BESZEL_AGENT_{key}"))
        .ok()
        .or_else(|| env::var(key).ok())
}

/// Host filesystem roots, like gopsutil's HostProc/HostSys/HostEtc: the
/// HOST_PROC/HOST_SYS/HOST_ETC environment variables point at the host's
/// mounts in the Kubernetes DaemonSet / locked-down Docker pattern, so
/// collection follows the host instead of the container. Empty values
/// fall back to the default, matching gopsutil; PathBuf::join absorbs
/// trailing slashes the way filepath.Join does.
fn host_root(var: &str, default: &str) -> PathBuf {
    host_root_from(get_env(var), default)
}

fn host_root_from(value: Option<String>, default: &str) -> PathBuf {
    value
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

pub fn proc_root() -> PathBuf {
    host_root("HOST_PROC", "/proc")
}

pub fn sys_root() -> PathBuf {
    host_root("HOST_SYS", "/sys")
}

pub fn etc_root() -> PathBuf {
    host_root("HOST_ETC", "/etc")
}

pub fn env_bool(key: &str) -> bool {
    get_env(key).map(|v| v == "true").unwrap_or(false)
}

pub fn http_client_builder() -> reqwest::ClientBuilder {
    crate::install_tls_provider();
    let mut builder = reqwest::Client::builder().no_proxy();
    let no_proxy = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| env::var(name).ok().filter(|v| !v.is_empty()))
        .and_then(|value| reqwest::NoProxy::from_string(&value));
    for (names, https) in [
        (["HTTP_PROXY", "http_proxy"], false),
        (["HTTPS_PROXY", "https_proxy"], true),
    ] {
        let Some(raw) = names
            .iter()
            .find_map(|name| env::var(name).ok().filter(|v| !v.is_empty()))
        else {
            continue;
        };
        let proxy = if https {
            reqwest::Proxy::https(&raw)
        } else {
            reqwest::Proxy::http(&raw)
        };
        if let Ok(proxy) = proxy {
            builder = builder.proxy(proxy.no_proxy(no_proxy.clone()));
        }
    }
    builder
}

pub fn http_client() -> reqwest::Client {
    http_client_builder()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Clone, Debug)]
pub struct ProxmoxConfig {
    pub token: String,
    pub url: String,
    pub node: String,
    pub insecure_tls: bool,
}

pub fn proxmox_config() -> Option<ProxmoxConfig> {
    proxmox_config_from(get_env)
}

fn proxmox_config_from(get: impl Fn(&str) -> Option<String>) -> Option<ProxmoxConfig> {
    let token = get("PROXMOX_TOKEN")?;
    if token.trim().is_empty() {
        return None;
    }
    let insecure_tls = match get("PROXMOX_INSECURE_TLS") {
        Some(value) => !value.trim().eq_ignore_ascii_case("false"),
        None => true,
    };
    Some(ProxmoxConfig {
        token,
        url: get("PROXMOX_URL").unwrap_or_default(),
        node: get("PROXMOX_NODE")
            .map(|value| value.trim().to_string())
            .unwrap_or_default(),
        insecure_tls,
    })
}

/// Parse a Go-style duration string such as "30m", "1h", "2h30m", "500ms".
/// Returns `None` on invalid input.
pub fn parse_duration(input: &str) -> Option<Duration> {
    // Go time.ParseDuration semantics: no surrounding whitespace, no "d"
    // unit, µs/μs accepted, overflow is an error rather than a panic.
    let s = input;
    if s.is_empty() {
        return None;
    }
    if s == "0" {
        return Some(Duration::ZERO);
    }
    let mut rest = s;
    let mut sign = 1.0f64;
    if let Some(stripped) = rest.strip_prefix('-') {
        sign = -1.0;
        rest = stripped;
    } else if let Some(stripped) = rest.strip_prefix('+') {
        rest = stripped;
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0.0f64;
    let mut saw_unit = false;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_len == 0 {
            return None;
        }
        let num: f64 = rest[..num_len].parse().ok()?;
        rest = &rest[num_len..];
        let unit_len = rest
            .find(|c: char| !(c.is_alphabetic()))
            .unwrap_or(rest.len());
        if unit_len == 0 {
            return None;
        }
        let mult = match &rest[..unit_len] {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += num * mult;
        saw_unit = true;
        rest = &rest[unit_len..];
    }
    if !saw_unit || !total.is_finite() {
        return None;
    }
    let secs = total * sign;
    if secs < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(secs).ok()
}

pub fn round_two(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

pub fn bytes_to_gigabytes(bytes: u64) -> f64 {
    round_two(bytes as f64 / 1_073_741_824.0)
}

pub fn bytes_to_megabytes(bytes: f64) -> f64 {
    round_two(bytes / 1_048_576.0)
}

pub fn saturating_sub(value: u64, sub: u64) -> u64 {
    value.saturating_sub(sub)
}

/// Locate or create a writable data directory, following the same preference
/// order as the Go agent.
pub fn get_data_dir(explicit: &[String]) -> Result<PathBuf, String> {
    if !explicit.is_empty() {
        return test_data_dirs(explicit.iter().map(PathBuf::from).collect());
    }
    let mut candidates = Vec::new();
    if let Some(dir) = get_env("DATA_DIR") {
        if !dir.is_empty() {
            candidates.push(PathBuf::from(dir));
        }
    }
    #[cfg(target_os = "windows")]
    {
        for var in ["APPDATA", "LOCALAPPDATA"] {
            if let Ok(dir) = env::var(var) {
                if !dir.is_empty() {
                    candidates.push(Path::new(&dir).join("beszel-agent"));
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    candidates.push(PathBuf::from("/var/lib/beszel-agent"));
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            candidates.push(Path::new(&home).join(".config").join("beszel"));
        }
    }
    test_data_dirs(candidates)
}

fn test_data_dirs(paths: Vec<PathBuf>) -> Result<PathBuf, String> {
    for path in &paths {
        if is_valid_data_dir(path, false) {
            return Ok(path.clone());
        }
    }
    for path in &paths {
        if path.exists() {
            continue;
        }
        if std::fs::create_dir_all(path).is_err() {
            continue;
        }
        if is_valid_data_dir(path, false) {
            return Ok(path.clone());
        }
    }
    Err("data directory not found".to_string())
}

fn is_valid_data_dir(path: &Path, create: bool) -> bool {
    if !path.exists() {
        if !create || std::fs::create_dir_all(path).is_err() {
            return false;
        }
    }
    if !path.is_dir() {
        return false;
    }
    let probe = path.join(".write-test");
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(probe);
            true
        }
        Err(_) => false,
    }
}

pub fn get_address(addr: &str) -> String {
    let mut addr = addr.to_string();
    if addr.is_empty() {
        addr = get_env("LISTEN").unwrap_or_default();
    }
    if addr.is_empty() {
        addr = get_env("PORT").unwrap_or_default();
    }
    if addr.is_empty() {
        return ":45876".to_string();
    }
    if get_network(&addr) != "unix" && !addr.contains(':') {
        addr = format!(":{addr}");
    }
    addr
}

pub fn get_network(addr: &str) -> String {
    if let Some(network) = get_env("NETWORK") {
        if !network.is_empty() {
            return network;
        }
    }
    if addr.starts_with('/') {
        "unix".to_string()
    } else {
        "tcp".to_string()
    }
}

/// Resolve the TCP bind address for NETWORK, like Go net.Listen:
/// tcp/tcp4/tcp6/unix are valid, anything else fails startup.
pub fn tcp_bind_addr(network: &str, addr: &str) -> Result<String, String> {
    let port = addr.rsplit(':').next().unwrap_or("");
    match network {
        "tcp" => Ok(match addr.strip_prefix(':') {
            Some(port) => format!("[::]:{port}"),
            None => addr.to_string(),
        }),
        "tcp4" => {
            if addr.starts_with(':') || addr.is_empty() {
                Ok(format!("0.0.0.0:{port}"))
            } else if addr.starts_with('[') {
                Err(format!("listen tcp4: address {addr}: not an IPv4 address"))
            } else {
                Ok(addr.to_string())
            }
        }
        "tcp6" => {
            if addr.starts_with(':') || addr.is_empty() {
                Ok(format!("[::]:{port}"))
            } else if addr.starts_with('[') {
                Ok(addr.to_string())
            } else {
                Err(format!("listen tcp6: address {addr}: not an IPv6 address"))
            }
        }
        other => Err(format!("listen {other}: unknown network")),
    }
}

pub fn get_token() -> Result<String, String> {
    if let Some(token) = get_env("TOKEN") {
        if !token.is_empty() {
            return Ok(token);
        }
    }
    let Some(file) = get_env("TOKEN_FILE").filter(|v| !v.is_empty()) else {
        return Err("must set TOKEN or TOKEN_FILE".to_string());
    };
    let content = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    parse_token_file(&content, &file)
}

pub fn parse_token_file(contents: &str, path: &str) -> Result<String, String> {
    let mut token = String::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !token.is_empty() {
            return Err(format!("{path} must contain a single token"));
        }
        token = line.to_string();
    }
    Ok(token)
}

/// Header name/value pairs from HUB_HEADERS, e.g.
/// `"CF-Access-Client-Id: abc, CF-Access-Client-Secret: def"`.
pub fn get_hub_headers() -> Result<Vec<(String, String)>, String> {
    let raw = get_env("HUB_HEADERS").unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut headers = Vec::new();
    let entries = raw
        .split(|c| c == ',' || c == '\n' || c == '\r')
        .filter(|s| !s.trim().is_empty());
    for (i, entry) in entries.enumerate() {
        let Some((name, value)) = entry.split_once(':') else {
            return Err(format!(
                "invalid HUB_HEADERS: entry {} is not a valid 'Name: value' pair",
                i + 1
            ));
        };
        let name = name.trim();
        let value = value.trim();
        if !valid_header_name(name) || !valid_header_value(value) {
            return Err(format!(
                "invalid HUB_HEADERS: entry {} is not a valid 'Name: value' pair",
                i + 1
            ));
        }
        headers.push((name.to_string(), value.to_string()));
    }
    Ok(headers)
}

/// Go httpguts.ValidHeaderFieldValue: HTAB, space, visible ASCII and
/// obs-text only.
fn valid_header_value(value: &str) -> bool {
    value
        .chars()
        .all(|c| c == '\t' || c == ' ' || ('\u{21}'..='\u{7e}').contains(&c) || ('\u{80}'..='\u{ff}').contains(&c))
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Resolve a host to its first IPv4 address when available, otherwise first
/// address. Lightweight helper used by network monitors.
pub fn resolve_host(host: &str, port: u16) -> Option<IpAddr> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| a.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_match_go_units() {
        assert_eq!(parse_duration("15m"), Some(Duration::from_secs(900)));
        assert_eq!(parse_duration("1h30m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_duration("bogus"), None);
        assert_eq!(parse_duration("1d"), None);
        assert_eq!(parse_duration(" 1h"), None);
        assert_eq!(parse_duration("1500µs"), Some(Duration::from_micros(1500)));
        assert_eq!(parse_duration("999999999999999999999h"), None);
    }

    #[test]
    fn token_file_parsing() {
        assert_eq!(parse_token_file("# c\n\nabc\n", "x").unwrap(), "abc");
        assert!(parse_token_file("a\nb\n", "x").is_err());
    }

    #[test]
    fn hub_headers_parsing() {
        std::env::set_var("HUB_HEADERS", "CF-Id: abc, CF-Secret: def");
        let headers = get_hub_headers().unwrap();
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0], ("CF-Id".into(), "abc".into()));
        std::env::set_var("HUB_HEADERS", "broken");
        assert!(get_hub_headers().is_err());
        std::env::remove_var("HUB_HEADERS");
    }

    #[test]
    fn proxmox_config_parsing() {
        let none = proxmox_config_from(|_| None);
        assert!(none.is_none());
        let blank = proxmox_config_from(|key| match key {
            "PROXMOX_TOKEN" => Some("  ".to_string()),
            _ => None,
        });
        assert!(blank.is_none());
        let config = proxmox_config_from(|key| match key {
            "PROXMOX_TOKEN" => Some("root@pam!beszel=secret".to_string()),
            "PROXMOX_NODE" => Some(" pve2 ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(config.url, "");
        assert_eq!(config.node, "pve2");
        assert!(config.insecure_tls);
        let config = proxmox_config_from(|key| match key {
            "PROXMOX_TOKEN" => Some("root@pam!beszel=secret".to_string()),
            "PROXMOX_URL" => Some("https://pve.lan:8006".to_string()),
            "PROXMOX_INSECURE_TLS" => Some(" FALSE ".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(config.url, "https://pve.lan:8006");
        assert!(!config.insecure_tls);
        let config = proxmox_config_from(|key| match key {
            "PROXMOX_TOKEN" => Some("root@pam!beszel=secret".to_string()),
            "PROXMOX_INSECURE_TLS" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(config.insecure_tls);
    }

    #[test]
    fn host_roots_match_gopsutil() {
        assert_eq!(host_root_from(None, "/proc"), PathBuf::from("/proc"));
        assert_eq!(
            host_root_from(Some(String::new()), "/proc"),
            PathBuf::from("/proc")
        );
        assert_eq!(
            host_root_from(Some("/host/proc".into()), "/proc").join("stat"),
            PathBuf::from("/host/proc/stat")
        );
        assert_eq!(
            host_root_from(Some("/host/proc/".into()), "/proc").join("stat"),
            PathBuf::from("/host/proc/stat")
        );
    }

    #[test]
    fn address_defaults_and_prefixing() {
        std::env::remove_var("LISTEN");
        std::env::remove_var("BESZEL_AGENT_LISTEN");
        std::env::remove_var("PORT");
        std::env::remove_var("BESZEL_AGENT_PORT");
        std::env::remove_var("NETWORK");
        std::env::remove_var("BESZEL_AGENT_NETWORK");
        assert_eq!(get_address(""), ":45876");
        assert_eq!(get_address("1234"), ":1234");
        assert_eq!(get_address("/tmp/agent.sock"), "/tmp/agent.sock");
        assert_eq!(get_network("/tmp/agent.sock"), "unix");
    }
    #[test]
    fn network_bind_validation() {
        assert_eq!(tcp_bind_addr("tcp", ":45876").unwrap(), "[::]:45876");
        assert_eq!(tcp_bind_addr("tcp4", ":45876").unwrap(), "0.0.0.0:45876");
        assert_eq!(tcp_bind_addr("tcp6", ":45876").unwrap(), "[::]:45876");
        assert_eq!(tcp_bind_addr("tcp4", "127.0.0.1:1").unwrap(), "127.0.0.1:1");
        assert!(tcp_bind_addr("tcp4", "[::1]:1").is_err());
        assert!(tcp_bind_addr("tcp6", "127.0.0.1:1").is_err());
        assert!(tcp_bind_addr("tcpx", ":45876").is_err());
        assert!(tcp_bind_addr("udp", ":45876").is_err());
    }

    #[test]
    fn hub_header_value_validation() {
        assert!(valid_header_value("abc def"));
        assert!(!valid_header_value("a\u{1}b"));
        assert!(!valid_header_value("a\u{7f}b"));
    }

}
