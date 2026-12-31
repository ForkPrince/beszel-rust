use crate::config::{http_client_builder, proxmox_config, round_two, ProxmoxConfig};
use crate::wire::{ProxmoxGuest, ProxmoxGuestDetails};
use futures_util::StreamExt;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const RESOURCES_TTL: Duration = Duration::from_secs(5);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
const RATE_HOLD: Duration = Duration::from_secs(20);
const DISK_SIZE_TTL: Duration = Duration::from_secs(10 * 60);
const DISK_SIZE_BUDGET: Duration = Duration::from_secs(2);
const DETAILS_TIMEOUT: Duration = Duration::from_secs(8);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 32 << 20;
const DEFAULT_URL: &str = "https://localhost:8006";
const API_PATH: &str = "/api2/json";

#[derive(Clone, Debug)]
pub struct PveError {
    message: String,
    status: Option<u16>,
    network: bool,
    timeout: bool,
    no_local_node: bool,
}

impl PveError {
    fn message(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: None,
            network: false,
            timeout: false,
            no_local_node: false,
        }
    }

    fn api(path: &str, status: u16, message: &str) -> Self {
        let hint = match status {
            401 => " (check PROXMOX_TOKEN)",
            403 if message.contains(".Audit") => " (the token needs the PVEAuditor role on /)",
            _ => "",
        };
        Self {
            message: format!("proxmox api {path}: {status} {message}{hint}"),
            status: Some(status),
            network: false,
            timeout: false,
            no_local_node: false,
        }
    }

    fn network(message: String, timeout: bool) -> Self {
        Self {
            message,
            status: None,
            network: true,
            timeout,
            no_local_node: false,
        }
    }

    fn no_local_node() -> Self {
        Self {
            message: "proxmox api /cluster/status: no local node".to_string(),
            status: None,
            network: false,
            timeout: false,
            no_local_node: true,
        }
    }

    pub fn is_status(&self, status: u16) -> bool {
        self.status == Some(status)
    }
}

impl fmt::Display for PveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PveError {}

pub fn proxmox_user_error(err: &PveError) -> String {
    if !err.network {
        return err.message.clone();
    }
    log::warn!("Proxmox guest details unavailable err={err}");
    if err.timeout {
        "the Proxmox API did not respond in time".to_string()
    } else {
        "cannot reach the Proxmox API (see the agent logs)".to_string()
    }
}

fn normalize_token(token: &str) -> Result<String, String> {
    let token = token.trim();
    let token = token.strip_prefix("PVEAPIToken=").unwrap_or(token);
    if !valid_token(token) {
        return Err("invalid Proxmox API token: expected USER@REALM!TOKENID=SECRET".to_string());
    }
    Ok(token.to_string())
}

fn valid_token(token: &str) -> bool {
    let Some((user_realm, rest)) = token.split_once('!') else {
        return false;
    };
    let Some((user, realm)) = user_realm.split_once('@') else {
        return false;
    };
    let Some((token_id, secret)) = rest.split_once('=') else {
        return false;
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '@' | '!' | '='))
    };
    valid_part(user)
        && valid_part(realm)
        && !token_id.is_empty()
        && token_id
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic())
            .unwrap_or(false)
        && token_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !secret.is_empty()
        && !secret.chars().any(|c| c.is_whitespace())
}

fn normalize_url(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let raw = if raw.is_empty() { DEFAULT_URL } else { raw };
    let raw = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let mut url = url::Url::parse(&raw).map_err(|e| format!("invalid Proxmox URL: {e}"))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err(format!("invalid Proxmox URL scheme {:?}", url.scheme()));
    }
    if url.host_str().map(|host| host.is_empty()).unwrap_or(true) {
        return Err("invalid Proxmox URL: missing host".to_string());
    }
    let path = url.path().trim_end_matches('/');
    let path = path.strip_suffix(API_PATH).unwrap_or(path);
    let path = format!("{path}{API_PATH}");
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string().trim_end_matches('/').to_string())
}

struct PveClient {
    base_url: String,
    auth_header: String,
    http: reqwest::Client,
}

impl PveClient {
    fn new(url: &str, token: &str, insecure_tls: bool) -> Result<Self, String> {
        let token = normalize_token(token)?;
        let base_url = normalize_url(url)?;
        let mut builder = http_client_builder().timeout(REQUEST_TIMEOUT);
        if insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        } else if let Some(tls) = native_tls_config() {
            builder = builder.use_preconfigured_tls(tls);
        }
        let http = builder.build().map_err(|e| e.to_string())?;
        Ok(Self {
            base_url,
            auth_header: format!("PVEAPIToken={token}"),
            http,
        })
    }

    async fn get_raw(&self, path: &str, deadline: Instant) -> Result<Option<Vec<u8>>, PveError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(PveError::network(
                format!("proxmox api {path}: context deadline exceeded"),
                true,
            ));
        }
        let response = self
            .http
            .get(format!("{}{path}", self.base_url))
            .header(reqwest::header::AUTHORIZATION, &self.auth_header)
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(remaining.min(REQUEST_TIMEOUT))
            .send()
            .await
            .map_err(|e| PveError::network(e.to_string(), e.is_timeout()))?;
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            let body = read_capped(response, 4096).await.unwrap_or_default();
            let message = error_message(status, &body);
            return Err(PveError::api(path, status.as_u16(), &message));
        }
        let body = read_capped(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|e| PveError::network(e.to_string(), e.is_timeout()))?;
        let envelope: Value = serde_json::from_slice(&body)
            .map_err(|e| PveError::message(format!("proxmox api {path}: decode response: {e}")))?;
        if !envelope.is_object() {
            return Err(PveError::message(format!(
                "proxmox api {path}: decode response: json: cannot unmarshal {} into Go value of type struct",
                json_type_name(&envelope)
            )));
        }
        Ok(extract_data_raw(&body))
    }

    async fn resources(&self, deadline: Instant) -> Result<Vec<Resource>, PveError> {
        let path = "/cluster/resources";
        let raw = self.get_raw(path, deadline).await?;
        let Some(raw) = raw else {
            return Err(decode_data_error(path, "unexpected end of JSON input"));
        };
        parse_resources(&raw).map_err(|e| decode_data_error(path, &e))
    }

    async fn local_node(&self, deadline: Instant) -> Result<String, PveError> {
        let path = "/cluster/status";
        let raw = self.get_raw(path, deadline).await?;
        let Some(raw) = raw else {
            return Err(decode_data_error(path, "unexpected end of JSON input"));
        };
        let entries = parse_cluster_status(&raw).map_err(|e| decode_data_error(path, &e))?;
        for entry in entries {
            if entry.entry_type == "node" && entry.local == 1 && !entry.name.is_empty() {
                return Ok(entry.name);
            }
        }
        Err(PveError::no_local_node())
    }

    async fn guest_status(
        &self,
        node: &str,
        guest_type: &str,
        vmid: u32,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, PveError> {
        let base = guest_path(node, guest_type, vmid)?;
        self.get_raw(&format!("{base}/status/current"), deadline)
            .await
    }

    async fn guest_config(
        &self,
        node: &str,
        guest_type: &str,
        vmid: u32,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, PveError> {
        let base = guest_path(node, guest_type, vmid)?;
        self.get_raw(&format!("{base}/config"), deadline).await
    }
}

fn native_tls_config() -> Option<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let mut added = 0usize;
    for cert in native.certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return None;
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .ok()
    .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
}

fn decode_data_error(path: &str, message: &str) -> PveError {
    PveError::message(format!("proxmox api {path}: decode data: {message}"))
}

fn guest_path(node: &str, guest_type: &str, vmid: u32) -> Result<String, PveError> {
    if guest_type != "qemu" && guest_type != "lxc" {
        return Err(PveError::message(format!(
            "invalid guest type {guest_type:?}"
        )));
    }
    Ok(format!(
        "/nodes/{}/{guest_type}/{vmid}",
        escape_path_segment(node)
    ))
}

fn escape_path_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

async fn read_capped(response: reqwest::Response, cap: usize) -> Result<Vec<u8>, reqwest::Error> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while body.len() < cap {
        match stream.next().await {
            Some(Ok(chunk)) => {
                let take = (cap - body.len()).min(chunk.len());
                body.extend_from_slice(&chunk[..take]);
            }
            Some(Err(e)) => return Err(e),
            None => break,
        }
    }
    Ok(body)
}

fn error_message(status: reqwest::StatusCode, body: &[u8]) -> String {
    if let Ok(payload) = serde_json::from_slice::<Value>(body) {
        if let Some(message) = payload.get("message").and_then(Value::as_str) {
            let message = message.trim();
            if !message.is_empty() {
                return message.to_string();
            }
        }
    }
    status
        .canonical_reason()
        .unwrap_or("Unknown Status")
        .to_string()
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
        pos += 1;
    }
    pos
}

fn scan_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut pos = start + 1;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\\' => pos += 2,
            b'"' => return Some(pos + 1),
            _ => pos += 1,
        }
    }
    None
}

fn scan_value(bytes: &[u8], start: usize) -> Option<usize> {
    let start = skip_ws(bytes, start);
    match *bytes.get(start)? {
        b'"' => scan_string(bytes, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut pos = start;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'"' => pos = scan_string(bytes, pos)?,
                    b'{' | b'[' => {
                        depth += 1;
                        pos += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        pos += 1;
                        if depth == 0 {
                            return Some(pos);
                        }
                    }
                    _ => pos += 1,
                }
            }
            None
        }
        _ => {
            let mut pos = start;
            while pos < bytes.len()
                && !matches!(
                    bytes[pos],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
                )
            {
                pos += 1;
            }
            if pos == start {
                None
            } else {
                Some(pos)
            }
        }
    }
}

fn object_entries(raw: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut pos = skip_ws(raw, 0);
    if raw.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let mut entries = Vec::new();
    loop {
        pos = skip_ws(raw, pos);
        if raw.get(pos) == Some(&b'}') {
            return Some(entries);
        }
        let key_end = scan_string(raw, pos)?;
        let key: String = serde_json::from_slice(&raw[pos..key_end]).ok()?;
        pos = skip_ws(raw, key_end);
        if raw.get(pos) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws(raw, pos + 1);
        let value_end = scan_value(raw, value_start)?;
        entries.push((key, raw[value_start..value_end].to_vec()));
        pos = skip_ws(raw, value_end);
        match raw.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => return Some(entries),
            _ => return None,
        }
    }
}

fn extract_data_raw(body: &[u8]) -> Option<Vec<u8>> {
    object_entries(body)?
        .into_iter()
        .rev()
        .find(|(key, _)| key == "data")
        .map(|(_, value)| value)
}

fn compact_json(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0;
    while pos < raw.len() {
        match raw[pos] {
            b'"' => {
                let end = scan_string(raw, pos).unwrap_or(raw.len());
                out.extend_from_slice(&raw[pos..end]);
                pos = end;
            }
            b' ' | b'\t' | b'\n' | b'\r' => pos += 1,
            byte => {
                out.push(byte);
                pos += 1;
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct Resource {
    pub id: String,
    pub resource_type: String,
    pub node: String,
    pub status: String,
    pub name: String,
    pub vmid: u64,
    pub template: u64,
    pub cpu: f64,
    pub max_cpu: f64,
    pub mem: u64,
    pub max_mem: u64,
    pub disk: u64,
    pub max_disk: u64,
    pub net_in: u64,
    pub net_out: u64,
    pub disk_read: u64,
    pub disk_write: u64,
    pub uptime: u64,
    pub tags: String,
    pub ha_state: String,
}

impl Resource {
    pub fn is_guest(&self) -> bool {
        self.resource_type == "qemu" || self.resource_type == "lxc"
    }
}

struct ClusterStatusEntry {
    entry_type: String,
    name: String,
    local: u64,
}

fn parse_flex_number_str(value: &str) -> f64 {
    let value = value.trim().trim_matches('"');
    match value.parse::<f64>() {
        Ok(number) if number.is_finite() => number,
        _ => 0.0,
    }
}

fn flex_float(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(number)) => number.as_f64().filter(|n| n.is_finite()).unwrap_or(0.0),
        Some(Value::String(text)) => parse_flex_number_str(text),
        _ => 0.0,
    }
}

fn flex_uint(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(number)) => {
            if let Some(unsigned) = number.as_u64() {
                return unsigned;
            }
            flex_uint_from_float(number.as_f64().unwrap_or(0.0))
        }
        Some(Value::String(text)) => {
            if let Ok(unsigned) = text.trim_matches('"').parse::<u64>() {
                return unsigned;
            }
            flex_uint_from_float(parse_flex_number_str(text))
        }
        _ => 0,
    }
}

fn flex_uint_from_float(value: f64) -> u64 {
    if value <= 0.0 || !value.is_finite() {
        0
    } else if value >= u64::MAX as f64 {
        u64::MAX
    } else {
        value as u64
    }
}

fn string_field(object: &serde_json::Map<String, Value>, key: &str) -> Result<String, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go struct field .{key} of type string",
            json_type_name(other)
        )),
    }
}

fn parse_resources(raw: &[u8]) -> Result<Vec<Resource>, String> {
    let value: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let items = match value {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) => items,
        other => {
            return Err(format!(
                "json: cannot unmarshal {} into Go value of type []pve.Resource",
                json_type_name(&other)
            ))
        }
    };
    let mut resources = Vec::with_capacity(items.len());
    for item in items {
        let object = match item {
            Value::Null => {
                resources.push(Resource::default());
                continue;
            }
            Value::Object(object) => object,
            other => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go value of type pve.Resource",
                    json_type_name(&other)
                ))
            }
        };
        resources.push(Resource {
            id: string_field(&object, "id")?,
            resource_type: string_field(&object, "type")?,
            node: string_field(&object, "node")?,
            status: string_field(&object, "status")?,
            name: string_field(&object, "name")?,
            vmid: flex_uint(object.get("vmid")),
            template: flex_uint(object.get("template")),
            cpu: flex_float(object.get("cpu")),
            max_cpu: flex_float(object.get("maxcpu")),
            mem: flex_uint(object.get("mem")),
            max_mem: flex_uint(object.get("maxmem")),
            disk: flex_uint(object.get("disk")),
            max_disk: flex_uint(object.get("maxdisk")),
            net_in: flex_uint(object.get("netin")),
            net_out: flex_uint(object.get("netout")),
            disk_read: flex_uint(object.get("diskread")),
            disk_write: flex_uint(object.get("diskwrite")),
            uptime: flex_uint(object.get("uptime")),
            tags: string_field(&object, "tags")?,
            ha_state: string_field(&object, "hastate")?,
        });
    }
    Ok(resources)
}

fn parse_cluster_status(raw: &[u8]) -> Result<Vec<ClusterStatusEntry>, String> {
    let value: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let items = match value {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) => items,
        other => {
            return Err(format!(
                "json: cannot unmarshal {} into Go value of type []pve.clusterStatusEntry",
                json_type_name(&other)
            ))
        }
    };
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let object = match item {
            Value::Null => {
                entries.push(ClusterStatusEntry {
                    entry_type: String::new(),
                    name: String::new(),
                    local: 0,
                });
                continue;
            }
            Value::Object(object) => object,
            other => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go value of type pve.clusterStatusEntry",
                    json_type_name(&other)
                ))
            }
        };
        entries.push(ClusterStatusEntry {
            entry_type: string_field(&object, "type")?,
            name: string_field(&object, "name")?,
            local: flex_uint(object.get("local")),
        });
    }
    Ok(entries)
}

fn is_vm_disk_key(key: &str) -> bool {
    for prefix in ["ide", "sata", "scsi", "virtio"] {
        if let Some(rest) = key.strip_prefix(prefix) {
            return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

pub fn vm_disk_size(config: &[u8]) -> Result<(u64, bool), String> {
    let value: Value = serde_json::from_slice(config).map_err(|e| e.to_string())?;
    let entries = match value {
        Value::Null => return Ok((0, true)),
        Value::Object(entries) => entries,
        other => {
            return Err(format!(
                "json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
                json_type_name(&other)
            ))
        }
    };
    let mut total = 0u64;
    let mut complete = true;
    for (key, value) in entries {
        let Value::String(drive) = value else {
            continue;
        };
        if !is_vm_disk_key(&key) {
            continue;
        }
        if let Some(size) = vm_drive_size(&drive) {
            total = total.wrapping_add(size);
            complete = complete && size > 0;
        }
    }
    Ok((total, complete))
}

fn vm_drive_size(drive: &str) -> Option<u64> {
    let (volume, opts) = match drive.split_once(',') {
        Some((volume, opts)) => (volume, opts),
        None => (drive, ""),
    };
    if volume == "none" || volume == "cdrom" || volume.contains(":iso/") {
        return None;
    }
    let mut size = 0;
    for opt in opts.split(',') {
        let (key, value) = match opt.split_once('=') {
            Some((key, value)) => (key, value),
            None => (opt, ""),
        };
        match key {
            "media" if value == "cdrom" => return None,
            "size" => size = parse_disk_size(value),
            _ => {}
        }
    }
    Some(size)
}

fn parse_disk_size(value: &str) -> u64 {
    if value.is_empty() {
        return 0;
    }
    let (number, multiplier) = match value.as_bytes()[value.len() - 1] {
        b'K' | b'k' => (&value[..value.len() - 1], (1u64 << 10) as f64),
        b'M' | b'm' => (&value[..value.len() - 1], (1u64 << 20) as f64),
        b'G' | b'g' => (&value[..value.len() - 1], (1u64 << 30) as f64),
        b'T' | b't' => (&value[..value.len() - 1], (1u64 << 40) as f64),
        _ => (value, 1.0),
    };
    match number.parse::<f64>() {
        Ok(number) if number > 0.0 && number.is_finite() => (number * multiplier) as u64,
        _ => 0,
    }
}

const LXC_ENVIRONMENT: &str = "lxc.environment";

pub fn redact_config(config: &[u8]) -> Result<Vec<u8>, String> {
    let value: Value = serde_json::from_slice(config).map_err(|e| e.to_string())?;
    if value.is_null() {
        return Ok(b"null".to_vec());
    }
    if !value.is_object() {
        return Err(format!(
            "json: cannot unmarshal {} into Go value of type map[string]json.RawMessage",
            json_type_name(&value)
        ));
    }
    let entries = object_entries(config)
        .ok_or_else(|| "json: cannot unmarshal into Go value of type map".to_string())?;
    let mut options: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (key, value) in entries {
        options.insert(key, value);
    }
    options.retain(|key, _| key != "env" && key != "args" && !key.starts_with(LXC_ENVIRONMENT));
    if let Some(raw) = options.remove("lxc") {
        let kept = redact_lxc_entries(&raw);
        if !kept.is_empty() {
            let redacted = serde_json::to_vec(&kept).map_err(|e| e.to_string())?;
            options.insert("lxc".to_string(), redacted);
        }
    }
    let mut out = Vec::new();
    out.push(b'{');
    for (index, (key, value)) in options.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(serde_json::to_string(key).unwrap_or_default().as_bytes());
        out.push(b':');
        out.extend_from_slice(&compact_json(value));
    }
    out.push(b'}');
    Ok(out)
}

fn redact_lxc_entries(raw: &[u8]) -> Vec<Vec<String>> {
    let Ok(entries) = serde_json::from_slice::<Vec<Vec<String>>>(raw) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter(|entry| entry.len() == 2 && !entry[0].trim_start().starts_with(LXC_ENVIRONMENT))
        .collect()
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Counters {
    net_out: u64,
    net_in: u64,
    disk_read: u64,
    disk_write: u64,
}

struct GuestRate {
    counters: Counters,
    uptime: u64,
    sampled_at: Instant,
    net_io: [u64; 2],
    disk_io: [u64; 2],
}

#[derive(Default)]
struct VmDisks {
    size: u64,
    complete: bool,
    boot_size: u64,
    checked_at: Option<Instant>,
    next_check: Option<Instant>,
    ok: bool,
}

#[derive(Default)]
struct State {
    node: String,
    resources: Option<Vec<Resource>>,
    fetched_at: Option<Instant>,
    last_err: Option<PveError>,
    retry_at: Option<Instant>,
    err_logged: bool,
    warned: HashSet<String>,
    rates: HashMap<u16, HashMap<u32, GuestRate>>,
    vm_disks: HashMap<u32, VmDisks>,
}

pub struct ProxmoxManager {
    client: PveClient,
    node_override: String,
    state: Mutex<State>,
    now_fn: Arc<dyn Fn() -> Instant + Send + Sync>,
    hostname_fn: Arc<dyn Fn() -> String + Send + Sync>,
}

impl ProxmoxManager {
    pub fn from_env() -> Option<Arc<Self>> {
        let config = proxmox_config()?;
        match Self::from_config(&config) {
            Ok(manager) => Some(manager),
            Err(err) => {
                log::warn!("Proxmox disabled err={err}");
                None
            }
        }
    }

    fn from_config(config: &ProxmoxConfig) -> Result<Arc<Self>, String> {
        let client = PveClient::new(&config.url, &config.token, config.insecure_tls)?;
        Ok(Arc::new(Self::new(client, config.node.clone())))
    }

    fn new(client: PveClient, node_override: String) -> Self {
        Self {
            client,
            node_override,
            state: Mutex::new(State::default()),
            now_fn: Arc::new(Instant::now),
            hostname_fn: Arc::new(crate::monitoring::system::hostname),
        }
    }

    fn now(&self) -> Instant {
        (self.now_fn)()
    }

    pub async fn get_guests(&self, cache_time_ms: u16) -> Result<Vec<ProxmoxGuest>, PveError> {
        let mut state = self.state.lock().await;
        self.refresh(&mut state, self.now() + REFRESH_TIMEOUT)
            .await?;
        let resources = state.resources.clone().unwrap_or_default();
        let fetched_at = state.fetched_at.unwrap_or_else(|| self.now());
        let node = state.node.clone();

        let mut host_cpus = 0.0;
        let mut node_known = false;
        for resource in &resources {
            if resource.node != node {
                continue;
            }
            node_known = true;
            if resource.resource_type == "node" {
                host_cpus = resource.max_cpu;
            }
        }
        if host_cpus <= 0.0 {
            host_cpus = std::thread::available_parallelism()
                .map(|count| count.get() as f64)
                .unwrap_or(1.0);
            if node_known {
                warn_once(
                    &mut state,
                    "node",
                    &format!(
                        "Proxmox node CPU count unavailable; using local CPU count. Grant the token the PVEAuditor role on / node={node}"
                    ),
                );
            }
        }

        let State {
            rates: all_rates,
            vm_disks,
            ..
        } = &mut *state;
        let rates = all_rates.entry(cache_time_ms).or_default();
        let mut seen = HashSet::new();
        let mut guests = Vec::with_capacity(resources.len());
        for resource in &resources {
            if !resource.is_guest()
                || resource.node != node
                || resource.template != 0
                || resource.vmid == 0
            {
                continue;
            }
            let vmid = resource.vmid as u32;
            let mut guest = ProxmoxGuest {
                vmid,
                name: resource.name.clone(),
                guest_type: resource.resource_type.clone(),
                status: resource.status.clone(),
                max_cpu: round_two(resource.max_cpu),
                max_mem: resource.max_mem,
                max_disk: resource.max_disk,
                tags: resource.tags.clone(),
                ha_state: resource.ha_state.clone(),
                ..Default::default()
            };
            if guest.name.is_empty() {
                guest.name = format!("{} {vmid}", resource.resource_type);
            }
            if resource.resource_type == "qemu" {
                if let Some(disks) = vm_disks.get(&vmid) {
                    if disks.ok {
                        if disks.complete {
                            guest.max_disk = disks.size;
                        } else {
                            guest.max_disk = guest.max_disk.max(disks.size);
                        }
                    }
                }
            }
            if guest.running() {
                seen.insert(vmid);
                guest.cpu = round_two(
                    (resource.cpu * resource.max_cpu / host_cpus * 100.0).clamp(0.0, 100.0),
                );
                guest.mem = resource.mem;
                guest.disk = resource.disk;
                guest.uptime = resource.uptime;
                let (net_io, disk_io) = update_rates(rates, fetched_at, vmid, resource);
                guest.net_io = net_io;
                guest.disk_io = disk_io;
            }
            guests.push(guest);
        }
        rates.retain(|vmid, _| seen.contains(vmid));

        if !node_known && !resources.is_empty() {
            warn_once(
                &mut state,
                "guests",
                &format!(
                    "No Proxmox resources found for node; set PROXMOX_NODE if the node name differs node={node}"
                ),
            );
        }
        Ok(guests)
    }

    pub async fn guest_details(&self, vmid: u32) -> Result<ProxmoxGuestDetails, PveError> {
        let deadline = self.now() + DETAILS_TIMEOUT;
        let (refresh_result, node, guest_type) = {
            let mut state = self.state.lock().await;
            let refresh_result = self.refresh(&mut state, deadline).await;
            let node = state.node.clone();
            let guest_type = state
                .resources
                .as_ref()
                .and_then(|resources| {
                    resources.iter().find(|resource| {
                        resource.is_guest() && resource.node == node && resource.vmid as u32 == vmid
                    })
                })
                .map(|resource| resource.resource_type.clone())
                .unwrap_or_default();
            (refresh_result, node, guest_type)
        };
        refresh_result?;
        if guest_type.is_empty() {
            return Err(PveError::message(format!(
                "guest {vmid} not found on node {node}"
            )));
        }
        let mut details = ProxmoxGuestDetails {
            guest_type: guest_type.clone(),
            ..Default::default()
        };
        details.status = self
            .client
            .guest_status(&node, &guest_type, vmid, deadline)
            .await?;
        let config = match self
            .client
            .guest_config(&node, &guest_type, vmid, deadline)
            .await
        {
            Ok(config) => config,
            Err(err) if err.is_status(403) => {
                log::debug!("Proxmox guest config unavailable vmid={vmid} err={err}");
                details.config_error = err.to_string();
                return Ok(details);
            }
            Err(err) => return Err(err),
        };
        let config = config.unwrap_or_default();
        details.config =
            Some(redact_config(&config).map_err(|err| {
                PveError::message(format!("invalid Proxmox guest config: {err}"))
            })?);
        Ok(details)
    }

    async fn refresh(&self, state: &mut State, deadline: Instant) -> Result<(), PveError> {
        let now = self.now();
        if state.resources.is_some() {
            if let Some(fetched_at) = state.fetched_at {
                if now.saturating_duration_since(fetched_at) < RESOURCES_TTL {
                    return Ok(());
                }
            }
        }
        if let Some(retry_at) = state.retry_at {
            if now < retry_at {
                return Err(state
                    .last_err
                    .clone()
                    .unwrap_or_else(|| PveError::message("proxmox api unavailable")));
            }
        }
        let deadline = deadline.min(now + REFRESH_TIMEOUT);
        let result = self.refresh_inner(state, deadline).await;
        match result {
            Ok(()) => {
                if state.err_logged {
                    log::info!("Proxmox API available node={}", state.node);
                }
                state.last_err = None;
                state.retry_at = None;
                state.err_logged = false;
                Ok(())
            }
            Err(err) => {
                state.retry_at = Some(now + RETRY_INTERVAL);
                if !state.err_logged {
                    state.err_logged = true;
                    log::warn!("Proxmox API unavailable err={err}");
                } else {
                    log::debug!("Proxmox API unavailable err={err}");
                }
                state.last_err = Some(err.clone());
                Err(err)
            }
        }
    }

    async fn refresh_inner(&self, state: &mut State, deadline: Instant) -> Result<(), PveError> {
        self.resolve_node(state, deadline).await?;
        let resources = self.client.resources(deadline).await?;
        state.resources = Some(resources);
        state.fetched_at = Some(self.now());
        self.update_vm_disk_sizes(state, deadline).await;
        Ok(())
    }

    async fn resolve_node(&self, state: &mut State, deadline: Instant) -> Result<(), PveError> {
        if !state.node.is_empty() {
            return Ok(());
        }
        if !self.node_override.is_empty() {
            state.node = self.node_override.clone();
            return Ok(());
        }
        match self.client.local_node(deadline).await {
            Ok(node) => {
                log::debug!("Proxmox node node={node}");
                state.node = node;
                Ok(())
            }
            Err(err) => {
                if !err.is_status(403) && !err.no_local_node {
                    return Err(err);
                }
                let host = (self.hostname_fn)();
                let host = host
                    .trim()
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if host.is_empty() {
                    let mut wrapped = err.clone();
                    wrapped.message =
                        format!("cannot determine Proxmox node name (set PROXMOX_NODE): {err}");
                    return Err(wrapped);
                }
                log::debug!("Proxmox node from hostname node={host} err={err}");
                state.node = host;
                Ok(())
            }
        }
    }

    async fn update_vm_disk_sizes(&self, state: &mut State, deadline: Instant) {
        let now = self.now();
        let resources = state.resources.clone().unwrap_or_default();
        let node = state.node.clone();
        let mut stale: Vec<Resource> = Vec::new();
        let mut seen = HashSet::new();
        for resource in &resources {
            if resource.resource_type != "qemu"
                || resource.node != node
                || resource.template != 0
                || resource.vmid == 0
            {
                continue;
            }
            let vmid = resource.vmid as u32;
            seen.insert(vmid);
            let disks = state.vm_disks.get(&vmid);
            let needs_check = match disks {
                None => true,
                Some(disks) => {
                    disks.boot_size != resource.max_disk
                        || disks.next_check.map(|next| now >= next).unwrap_or(true)
                }
            };
            if needs_check {
                stale.push(resource.clone());
            }
        }
        state.vm_disks.retain(|vmid, _| seen.contains(vmid));
        if stale.is_empty() {
            return;
        }
        stale.sort_by_key(|resource| {
            state
                .vm_disks
                .get(&(resource.vmid as u32))
                .and_then(|disks| disks.checked_at)
        });
        let budget_deadline = deadline.min(now + DISK_SIZE_BUDGET);
        for (index, resource) in stale.iter().enumerate() {
            let vmid = resource.vmid as u32;
            let config_result = self
                .client
                .guest_config(&node, &resource.resource_type, vmid, budget_deadline)
                .await;
            if config_result.is_err() && self.now() >= budget_deadline && index > 0 {
                return;
            }
            let size_result = match config_result {
                Ok(config) => vm_disk_size(&config.unwrap_or_default()).map_err(PveError::message),
                Err(err) => Err(err),
            };
            let disks = state.vm_disks.entry(vmid).or_default();
            disks.boot_size = resource.max_disk;
            disks.checked_at = Some(now);
            disks.next_check = Some(now + RETRY_INTERVAL);
            match size_result {
                Ok((size, complete)) => {
                    disks.size = size;
                    disks.complete = complete;
                    disks.ok = true;
                    disks.next_check = Some(now + DISK_SIZE_TTL);
                }
                Err(err) => {
                    warn_once(
                        state,
                        "vmconfig",
                        &format!(
                            "Cannot read Proxmox VM config; disk size may only include the boot disk vmid={vmid} err={err}"
                        ),
                    );
                    log::debug!("Proxmox VM config unavailable vmid={vmid} err={err}");
                }
            }
        }
    }
}

fn warn_once(state: &mut State, key: &str, message: &str) {
    if state.warned.insert(key.to_string()) {
        log::warn!("{message}");
    }
}

fn update_rates(
    rates: &mut HashMap<u32, GuestRate>,
    fetched_at: Instant,
    vmid: u32,
    resource: &Resource,
) -> ([u64; 2], [u64; 2]) {
    let current = Counters {
        net_out: resource.net_out,
        net_in: resource.net_in,
        disk_read: resource.disk_read,
        disk_write: resource.disk_write,
    };
    let uptime = resource.uptime;
    let Some(previous) = rates.get_mut(&vmid) else {
        rates.insert(
            vmid,
            GuestRate {
                counters: current,
                uptime,
                sampled_at: fetched_at,
                net_io: [0, 0],
                disk_io: [0, 0],
            },
        );
        return ([0, 0], [0, 0]);
    };
    if uptime < previous.uptime
        || current.net_out < previous.counters.net_out
        || current.net_in < previous.counters.net_in
        || current.disk_read < previous.counters.disk_read
        || current.disk_write < previous.counters.disk_write
    {
        *previous = GuestRate {
            counters: current,
            uptime,
            sampled_at: fetched_at,
            net_io: [0, 0],
            disk_io: [0, 0],
        };
        return ([0, 0], [0, 0]);
    }
    let mut elapsed = (uptime - previous.uptime) as f64;
    if elapsed == 0.0 {
        if current == previous.counters {
            if fetched_at.saturating_duration_since(previous.sampled_at) >= RATE_HOLD {
                previous.net_io = [0, 0];
                previous.disk_io = [0, 0];
            }
            return (previous.net_io, previous.disk_io);
        }
        elapsed = fetched_at
            .saturating_duration_since(previous.sampled_at)
            .as_secs_f64();
        if elapsed <= 0.0 {
            return (previous.net_io, previous.disk_io);
        }
    }
    let rate = |current: u64, previous: u64| ((current - previous) as f64 / elapsed) as u64;
    previous.net_io = [
        rate(current.net_out, previous.counters.net_out),
        rate(current.net_in, previous.counters.net_in),
    ];
    previous.disk_io = [
        rate(current.disk_read, previous.counters.disk_read),
        rate(current.disk_write, previous.counters.disk_write),
    ];
    previous.counters = current;
    previous.uptime = uptime;
    previous.sampled_at = fetched_at;
    (previous.net_io, previous.disk_io)
}

pub fn proxmox_guest_counts(guests: &[ProxmoxGuest]) -> Vec<u16> {
    let running = guests.iter().filter(|guest| guest.running()).count();
    vec![
        guests.len().min(u16::MAX as usize) as u16,
        running.min(u16::MAX as usize) as u16,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeState {
        resources: String,
        resources_code: u16,
        resources_message: String,
        status_code: u16,
        status_message: String,
        status_calls: usize,
        resources_calls: usize,
        configs: HashMap<String, (u16, String)>,
        config_calls: HashMap<String, usize>,
        guest_status: HashMap<String, (u16, String)>,
        authorization: String,
    }

    struct FakePve {
        addr: std::net::SocketAddr,
        state: Arc<StdMutex<FakeState>>,
    }

    impl FakePve {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(StdMutex::new(FakeState::default()));
            let server_state = state.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else {
                        continue;
                    };
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(read) => {
                                request.extend_from_slice(&buf[..read]);
                                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let request = String::from_utf8_lossy(&request).to_string();
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or_default()
                        .to_string();
                    let authorization = request
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .starts_with("authorization:")
                                .then(|| line.split_once(':').unwrap().1.trim().to_string())
                        })
                        .unwrap_or_default();
                    let (code, body) = {
                        let mut state = server_state.lock().unwrap();
                        state.authorization = authorization;
                        if path == "/api2/json/cluster/status" {
                            state.status_calls += 1;
                            if state.status_code != 0 {
                                (
                                    state.status_code,
                                    format!(
                                        "{{\"data\":null,\"message\":{:?}}}",
                                        state.status_message
                                    ),
                                )
                            } else {
                                (
                                    200,
                                    "{\"data\":[{\"type\":\"node\",\"name\":\"pve\",\"local\":1},{\"type\":\"node\",\"name\":\"other\",\"local\":0}]}"
                                        .to_string(),
                                )
                            }
                        } else if path == "/api2/json/cluster/resources" {
                            state.resources_calls += 1;
                            if state.resources_code != 0 {
                                (
                                    state.resources_code,
                                    format!(
                                        "{{\"data\":null,\"message\":{:?}}}",
                                        state.resources_message
                                    ),
                                )
                            } else {
                                (200, format!("{{\"data\":[{}]}}", state.resources))
                            }
                        } else if path.ends_with("/config") {
                            *state.config_calls.entry(path.clone()).or_default() += 1;
                            state
                                .configs
                                .get(&path)
                                .cloned()
                                .unwrap_or((501, "{\"message\":\"not implemented\"}".to_string()))
                        } else if path.ends_with("/status/current") {
                            state.guest_status.get(&path).cloned().unwrap_or((
                                200,
                                "{\"data\":{\"status\":\"running\",\"qmpstatus\":\"running\"}}"
                                    .to_string(),
                            ))
                        } else {
                            (501, "{\"message\":\"not implemented\"}".to_string())
                        }
                    };
                    let response = format!(
                        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                }
            });
            Self { addr, state }
        }

        fn set_resources(&self, resources: &str) {
            self.state.lock().unwrap().resources = resources.to_string();
        }

        fn set_config(&self, path: &str, code: u16, body: &str) {
            self.state
                .lock()
                .unwrap()
                .configs
                .insert(path.to_string(), (code, body.to_string()));
        }

        fn config_calls(&self, path: &str) -> usize {
            self.state
                .lock()
                .unwrap()
                .config_calls
                .get(path)
                .copied()
                .unwrap_or(0)
        }
    }

    fn test_manager(fake: &FakePve, node: &str) -> (Arc<ProxmoxManager>, Arc<StdMutex<Instant>>) {
        let client = PveClient::new(
            &format!("http://{}", fake.addr),
            "root@pam!test=secret",
            true,
        )
        .unwrap();
        let mut manager = ProxmoxManager::new(client, node.to_string());
        let clock = Arc::new(StdMutex::new(Instant::now()));
        let manager_clock = clock.clone();
        manager.now_fn = Arc::new(move || *manager_clock.lock().unwrap());
        manager.hostname_fn = Arc::new(|| "pve.example.com".to_string());
        (Arc::new(manager), clock)
    }

    fn advance(clock: &Arc<StdMutex<Instant>>, duration: Duration) {
        let mut now = clock.lock().unwrap();
        *now += duration;
    }

    const NODE_RESOURCE: &str =
        "{\"id\":\"node/pve\",\"type\":\"node\",\"node\":\"pve\",\"status\":\"online\",\"maxcpu\":8}";

    fn vm_resource(vmid: u32, node: &str, status: &str, counters: [u64; 4], uptime: u64) -> String {
        let [net_out, net_in, read, write] = counters;
        format!(
            "{{\"id\":\"qemu/{vmid}\",\"type\":\"qemu\",\"vmid\":{vmid},\"name\":\"vm{vmid}\",\"node\":\"{node}\",\"status\":\"{status}\",\"cpu\":0.5,\"maxcpu\":4,\"mem\":2097152,\"maxmem\":4194304,\"maxdisk\":1000,\"netout\":{net_out},\"netin\":{net_in},\"diskread\":{read},\"diskwrite\":{write},\"uptime\":{uptime}}}"
        )
    }

    #[test]
    fn normalize_url_cases() {
        let cases = [
            ("", "https://localhost:8006/api2/json"),
            ("https://10.0.0.2:8006", "https://10.0.0.2:8006/api2/json"),
            ("https://10.0.0.2:8006/", "https://10.0.0.2:8006/api2/json"),
            (
                "https://10.0.0.2:8006/api2/json",
                "https://10.0.0.2:8006/api2/json",
            ),
            (
                "https://10.0.0.2:8006/api2/json/",
                "https://10.0.0.2:8006/api2/json",
            ),
            ("pve.lan:8006", "https://pve.lan:8006/api2/json"),
            ("https://proxy.lan/pve", "https://proxy.lan/pve/api2/json"),
            ("  http://pve:8006  ", "http://pve:8006/api2/json"),
        ];
        for (input, want) in cases {
            assert_eq!(normalize_url(input).unwrap(), want, "{input}");
        }
        assert!(normalize_url("ftp://pve:8006").is_err());
        assert!(normalize_url("https://").is_err());
    }

    #[test]
    fn token_validation() {
        for token in [
            "beszel@pve!monitor=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "PVEAPIToken=beszel@pve!monitor=secret",
            "  root@pam!beszel=secret  ",
            "user.name@my-realm!tok_1.a-b=secret",
        ] {
            assert!(normalize_token(token).is_ok(), "{token}");
        }
        for token in [
            "",
            "root@pam",
            "root@pam!beszel",
            "root@pam!beszel=",
            "root!beszel=secret",
            "root@pam!1bad=secret",
            "root@pam=secret",
        ] {
            assert!(normalize_token(token).is_err(), "{token}");
        }
        assert_eq!(
            normalize_token("PVEAPIToken=root@pam!beszel=secret").unwrap(),
            "root@pam!beszel=secret"
        );
    }

    #[test]
    fn flex_numbers_and_resource_parsing() {
        let resources = parse_resources(
            br#"[
                {"id":"qemu/100","type":"qemu","node":"pve","status":"running","name":"vm","vmid":100,"template":0,
                 "cpu":0.25,"maxcpu":4,"mem":1073741824,"maxmem":4294967296,"disk":0,"maxdisk":34359738368,
                 "netin":1000,"netout":2000,"diskread":3000,"diskwrite":4000,"uptime":3600,"tags":"a;b","hastate":"started"},
                {"id":"lxc/101","type":"lxc","node":"pve","status":"stopped","name":"ct","vmid":"101","template":"",
                 "cpu":"0.5","maxcpu":"1.5","mem":null,"netin":-1}
            ]"#,
        )
        .unwrap();
        assert_eq!(resources.len(), 2);
        assert!(resources[0].is_guest());
        assert_eq!(resources[0].vmid, 100);
        assert_eq!(resources[0].cpu, 0.25);
        assert_eq!(resources[0].net_out, 2000);
        assert_eq!(resources[0].tags, "a;b");
        assert_eq!(resources[0].ha_state, "started");
        assert_eq!(resources[1].vmid, 101);
        assert_eq!(resources[1].template, 0);
        assert_eq!(resources[1].cpu, 0.5);
        assert_eq!(resources[1].max_cpu, 1.5);
        assert_eq!(resources[1].mem, 0);
        assert_eq!(resources[1].net_in, 0);

        let value: Value = serde_json::from_str(
            r#"{"a":"18446744073709551615","b":1.9e3,"c":"bogus","d":true,"e":{}}"#,
        )
        .unwrap();
        assert_eq!(flex_uint(value.get("a")), u64::MAX);
        assert_eq!(flex_uint(value.get("b")), 1900);
        assert_eq!(flex_float(value.get("c")), 0.0);
        assert_eq!(flex_float(value.get("d")), 0.0);
        assert_eq!(flex_uint(value.get("e")), 0);
    }

    #[test]
    fn vm_disk_size_cases() {
        let (size, complete) = vm_disk_size(
            br#"{
                "scsi0":"local-lvm:vm-100-disk-0,iothread=1,size=32G",
                "virtio1":"/dev/disk/by-id/ata-disk,size=1953514584K",
                "sata0":"local:iso/boot.iso,media=disk,size=96M",
                "ide2":"none,media=cdrom",
                "ide0":"cdrom,media=cdrom",
                "scsi2":"nfs:100/vm-100-disk-1.qcow2,size=1.5G",
                "scsi3":"local-lvm:vm-100-disk-2,size=4096",
                "efidisk0":"local-lvm:vm-100-disk-3,size=4M",
                "tpmstate0":"local-lvm:vm-100-disk-4,size=4M",
                "unused0":"local-lvm:vm-100-disk-5",
                "sockets":1
            }"#,
        )
        .unwrap();
        assert_eq!(size, (32 << 30) + (1953514584 << 10) + (3 << 29) + 4096);
        assert!(complete);

        let (size, complete) = vm_disk_size(
            br#"{"scsi0":"/dev/disk/by-id/ata-disk,discard=on","scsi1":"local-lvm:vm-100-disk-0,size=32G"}"#,
        )
        .unwrap();
        assert_eq!(size, 32 << 30);
        assert!(!complete);
        assert!(vm_disk_size(b"[]").is_err());
        assert_eq!(vm_disk_size(b"null").unwrap(), (0, true));
        for (input, want) in [
            ("", 0),
            ("10", 10),
            ("2k", 2048),
            ("1T", 1 << 40),
            ("x", 0),
            ("-1G", 0),
        ] {
            assert_eq!(parse_disk_size(input), want, "{input}");
        }
    }

    #[test]
    fn redact_config_cases() {
        let cases: [(&str, &str); 9] = [
            (
                r#"{"hostname":"ct","cores":2,"env":"DB_PASSWORD=secret","lxc":[["lxc.environment","A=secret"],["lxc.environment.runtime","B=secret"],["lxc.environment.hooks","C=secret"],["lxc.apparmor.profile","unconfined"]]}"#,
                r#"{"hostname":"ct","cores":2,"lxc":[["lxc.apparmor.profile","unconfined"]]}"#,
            ),
            (
                r#"{"name":"vm","memory":"2048","args":"-vnc :1,password=secret"}"#,
                r#"{"name":"vm","memory":"2048"}"#,
            ),
            (
                r#"{"cores":1,"lxc.environment.runtime":"A=secret"}"#,
                r#"{"cores":1}"#,
            ),
            (
                r#"{"cores":1,"lxc":[["lxc.environment","A=secret"]]}"#,
                r#"{"cores":1}"#,
            ),
            (
                r#"{"cores":1,"lxc":{"lxc.environment":"A=secret"}}"#,
                r#"{"cores":1}"#,
            ),
            (
                r#"{"cores":1,"lxc":[["lxc.environment = A=secret"]]}"#,
                r#"{"cores":1}"#,
            ),
            (
                r#"{"cores":2,"description":"env notes"}"#,
                r#"{"cores":2,"description":"env notes"}"#,
            ),
            (
                r#"{"n":12345678901234567890}"#,
                r#"{"n":12345678901234567890}"#,
            ),
            ("null", "null"),
        ];
        for (config, want) in cases {
            let got = redact_config(config.as_bytes()).unwrap();
            assert!(
                !String::from_utf8_lossy(&got).contains("secret"),
                "{config}"
            );
            let got_value: Value = serde_json::from_slice(&got).unwrap();
            let want_value: Value = serde_json::from_str(want).unwrap();
            assert_eq!(got_value, want_value, "{config}");
        }
        let got = redact_config(br#"{"n":12345678901234567890}"#).unwrap();
        assert_eq!(got, br#"{"n":12345678901234567890}"#.to_vec());
        for config in ["", "[]", "\"env\""] {
            assert!(redact_config(config.as_bytes()).is_err(), "{config}");
        }
    }

    #[tokio::test]
    async fn get_guests_fixture() {
        let fake = FakePve::start();
        fake.set_resources(&format!(
            "{NODE_RESOURCE},{},{},{},\
             {{\"id\":\"qemu/9000\",\"type\":\"qemu\",\"vmid\":9000,\"name\":\"tmpl\",\"node\":\"pve\",\"status\":\"stopped\",\"template\":1}},\
             {{\"id\":\"lxc/103\",\"type\":\"lxc\",\"vmid\":103,\"node\":\"pve\",\"status\":\"running\",\"cpu\":0.5,\"maxcpu\":8,\"mem\":1048576,\"disk\":500,\"maxdisk\":1000,\"tags\":\"web;prod\"}}",
            vm_resource(100, "pve", "running", [0, 0, 0, 0], 100),
            vm_resource(101, "pve", "stopped", [0, 0, 0, 0], 0),
            vm_resource(102, "other", "running", [0, 0, 0, 0], 100),
        ));
        let (manager, _clock) = test_manager(&fake, "");
        let guests = manager.get_guests(60_000).await.unwrap();
        assert_eq!(guests.len(), 3);
        assert_eq!(
            fake.state.lock().unwrap().authorization,
            "PVEAPIToken=root@pam!test=secret"
        );
        let vm = guests.iter().find(|guest| guest.vmid == 100).unwrap();
        assert_eq!(vm.name, "vm100");
        assert_eq!(vm.guest_type, "qemu");
        assert_eq!(vm.cpu, 25.0);
        assert_eq!(vm.max_cpu, 4.0);
        assert_eq!(vm.mem, 2097152);
        assert_eq!(vm.max_mem, 4194304);
        assert_eq!(vm.uptime, 100);
        let stopped = guests.iter().find(|guest| guest.vmid == 101).unwrap();
        assert_eq!(stopped.status, "stopped");
        assert_eq!(stopped.cpu, 0.0);
        assert_eq!(stopped.mem, 0);
        assert_eq!(stopped.max_mem, 4194304);
        let ct = guests.iter().find(|guest| guest.vmid == 103).unwrap();
        assert_eq!(ct.name, "lxc 103");
        assert_eq!(ct.cpu, 50.0);
        assert_eq!(ct.disk, 500);
        assert_eq!(ct.tags, "web;prod");
        assert_eq!(proxmox_guest_counts(&guests), vec![3, 2]);
    }

    #[tokio::test]
    async fn rates_hold_and_reset() {
        let fake = FakePve::start();
        fake.set_resources(&format!(
            "{NODE_RESOURCE},{}",
            vm_resource(100, "pve", "running", [1000, 2000, 3000, 4000], 100)
        ));
        let (manager, clock) = test_manager(&fake, "pve");
        let guest = manager.get_guests(1000).await.unwrap().remove(0);
        assert_eq!(guest.net_io, [0, 0]);
        assert_eq!(guest.disk_io, [0, 0]);

        advance(&clock, Duration::from_secs(10));
        fake.set_resources(&format!(
            "{NODE_RESOURCE},{}",
            vm_resource(100, "pve", "running", [11000, 22000, 33000, 44000], 110)
        ));
        let guest = manager.get_guests(1000).await.unwrap().remove(0);
        assert_eq!(guest.net_io, [1000, 2000]);
        assert_eq!(guest.disk_io, [3000, 4000]);

        advance(&clock, Duration::from_secs(1));
        let guest = manager.get_guests(1000).await.unwrap().remove(0);
        assert_eq!(guest.net_io, [1000, 2000]);
        assert_eq!(fake.state.lock().unwrap().resources_calls, 2);

        advance(&clock, Duration::from_secs(5));
        let guest = manager.get_guests(1000).await.unwrap().remove(0);
        assert_eq!(guest.net_io, [1000, 2000]);
        assert_eq!(fake.state.lock().unwrap().resources_calls, 3);

        advance(&clock, Duration::from_secs(20));
        let guest = manager.get_guests(1000).await.unwrap().remove(0);
        assert_eq!(guest.net_io, [0, 0]);
        assert_eq!(guest.disk_io, [0, 0]);

        advance(&clock, Duration::from_secs(60));
        fake.set_resources(&format!(
            "{NODE_RESOURCE},{}",
            vm_resource(100, "pve", "running", [10, 10, 10, 10], 5)
        ));
        let guest = manager.get_guests(1000).await.unwrap().remove(0);
        assert_eq!(guest.net_io, [0, 0]);

        advance(&clock, Duration::from_secs(10));
        fake.set_resources(&format!(
            "{NODE_RESOURCE},{}",
            vm_resource(100, "pve", "stopped", [0, 0, 0, 0], 0)
        ));
        manager.get_guests(1000).await.unwrap();
        let state = manager.state.lock().await;
        assert!(state
            .rates
            .get(&1000)
            .map(|rates| rates.is_empty())
            .unwrap_or(true));
    }

    #[tokio::test]
    async fn node_resolution_and_retry_backoff() {
        let fake = FakePve::start();
        fake.set_resources(NODE_RESOURCE);
        let (manager, _clock) = test_manager(&fake, "pve2");
        manager.get_guests(60_000).await.unwrap();
        assert_eq!(fake.state.lock().unwrap().status_calls, 0);

        let fake = FakePve::start();
        fake.set_resources(NODE_RESOURCE);
        fake.state.lock().unwrap().status_code = 403;
        fake.state.lock().unwrap().status_message =
            "Permission check failed (/, Sys.Audit)".to_string();
        let (manager, _clock) = test_manager(&fake, "");
        let guests = manager.get_guests(60_000).await.unwrap();
        assert!(guests.is_empty());
        assert_eq!(proxmox_guest_counts(&guests), vec![0, 0]);

        let fake = FakePve::start();
        fake.state.lock().unwrap().status_code = 401;
        let (manager, _clock) = test_manager(&fake, "");
        let err = manager.get_guests(60_000).await.unwrap_err();
        assert!(err.is_status(401));
        assert!(err.to_string().contains("check PROXMOX_TOKEN"));

        let fake = FakePve::start();
        fake.state.lock().unwrap().resources_code = 500;
        let (manager, clock) = test_manager(&fake, "pve");
        assert!(manager.get_guests(60_000).await.is_err());
        advance(&clock, Duration::from_secs(10));
        assert!(manager.get_guests(60_000).await.is_err());
        assert_eq!(fake.state.lock().unwrap().resources_calls, 1);
        fake.state.lock().unwrap().resources_code = 0;
        fake.set_resources(NODE_RESOURCE);
        advance(&clock, RETRY_INTERVAL);
        let guests = manager.get_guests(60_000).await.unwrap();
        assert!(guests.is_empty());
        assert_eq!(fake.state.lock().unwrap().resources_calls, 2);
    }

    #[tokio::test]
    async fn guest_details_and_config_errors() {
        let fake = FakePve::start();
        fake.set_resources(&format!(
            "{NODE_RESOURCE},{}",
            vm_resource(100, "pve", "running", [0, 0, 0, 0], 1)
        ));
        fake.set_config(
            "/api2/json/nodes/pve/qemu/100/config",
            200,
            "{\"data\":{\"name\":\"web\",\"cores\":4,\"env\":\"KEY=secret\",\"args\":\"secret\"}}",
        );
        let (manager, _clock) = test_manager(&fake, "pve");
        let details = manager.guest_details(100).await.unwrap();
        assert_eq!(details.guest_type, "qemu");
        let status: Value = serde_json::from_slice(&details.status.unwrap()).unwrap();
        assert_eq!(status["status"], "running");
        let config: Value = serde_json::from_slice(&details.config.unwrap()).unwrap();
        assert_eq!(config, serde_json::json!({"name": "web", "cores": 4}));
        assert!(details.config_error.is_empty());
        let err = manager.guest_details(555).await.unwrap_err();
        assert_eq!(err.to_string(), "guest 555 not found on node pve");

        fake.set_config(
            "/api2/json/nodes/pve/qemu/100/config",
            403,
            "{\"data\":null,\"message\":\"Permission check failed (/vms/100, VM.Config.Options)\\n\"}",
        );
        let details = manager.guest_details(100).await.unwrap();
        assert!(details.status.is_some());
        assert!(details.config.is_none());
        assert_eq!(
            details.config_error,
            "proxmox api /nodes/pve/qemu/100/config: 403 Permission check failed (/vms/100, VM.Config.Options)"
        );

        fake.set_config(
            "/api2/json/nodes/pve/qemu/100/config",
            500,
            "{\"message\":\"boom\"}",
        );
        let err = manager.guest_details(100).await.unwrap_err();
        assert!(err.is_status(500));
    }

    #[tokio::test]
    async fn vm_disk_sizes_from_config() {
        let fake = FakePve::start();
        fake.set_resources(&format!(
            "{NODE_RESOURCE},\
             {{\"id\":\"qemu/107\",\"type\":\"qemu\",\"vmid\":107,\"node\":\"pve\",\"status\":\"running\",\"maxdisk\":100663296}},\
             {{\"id\":\"lxc/103\",\"type\":\"lxc\",\"vmid\":103,\"node\":\"pve\",\"status\":\"running\",\"disk\":500,\"maxdisk\":1000}}"
        ));
        fake.set_config(
            "/api2/json/nodes/pve/qemu/107/config",
            200,
            "{\"data\":{\"sata0\":\"local:iso/opencore.iso,cache=unsafe,media=disk,size=96M\",\"virtio0\":\"local-lvm:vm-107-disk-1,cache=none,discard=on,size=128G\",\"scsi1\":\"local-lvm:vm-107-disk-2,size=1T\",\"ide2\":\"local:iso/debian.iso,media=cdrom,size=600M\",\"efidisk0\":\"local-lvm:vm-107-disk-0,efitype=4m,size=4M\",\"cores\":4}}",
        );
        let (manager, clock) = test_manager(&fake, "pve");
        let guests = manager.get_guests(60_000).await.unwrap();
        let vm = guests.iter().find(|guest| guest.vmid == 107).unwrap();
        assert_eq!(vm.max_disk, (128 << 30) + (1 << 40));
        let ct = guests.iter().find(|guest| guest.vmid == 103).unwrap();
        assert_eq!(ct.max_disk, 1000);
        assert_eq!(fake.config_calls("/api2/json/nodes/pve/lxc/103/config"), 0);
        assert_eq!(fake.config_calls("/api2/json/nodes/pve/qemu/107/config"), 1);

        advance(&clock, RESOURCES_TTL);
        manager.get_guests(60_000).await.unwrap();
        assert_eq!(fake.config_calls("/api2/json/nodes/pve/qemu/107/config"), 1);

        fake.set_config(
            "/api2/json/nodes/pve/qemu/107/config",
            200,
            "{\"data\":{\"virtio0\":\"local-lvm:vm-107-disk-1,size=256G\"}}",
        );
        advance(&clock, DISK_SIZE_TTL);
        let guests = manager.get_guests(60_000).await.unwrap();
        let vm = guests.iter().find(|guest| guest.vmid == 107).unwrap();
        assert_eq!(vm.max_disk, 256 << 30);
        assert_eq!(fake.config_calls("/api2/json/nodes/pve/qemu/107/config"), 2);
    }

    #[test]
    fn user_error_mapping() {
        let api = PveError::api(
            "/cluster/resources",
            403,
            "Permission check failed (/, Sys.Audit)",
        );
        assert!(proxmox_user_error(&api).contains("PVEAuditor"));
        let timeout = PveError::network("timed out".to_string(), true);
        assert_eq!(
            proxmox_user_error(&timeout),
            "the Proxmox API did not respond in time"
        );
        let network = PveError::network("connect 127.0.0.1 refused".to_string(), false);
        assert_eq!(
            proxmox_user_error(&network),
            "cannot reach the Proxmox API (see the agent logs)"
        );
    }
}
