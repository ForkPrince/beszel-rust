//! Network monitor probes, scheduling, history and certificate tracking.

use crate::config::{http_client_builder, resolve_host};
use crate::wire::{MonitorConfig, MonitorResult, MonitorSyncRequest};
use ciborium::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

use crate::AtomicI64Compat as AtomicI64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::task::AbortHandle;

pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MONITOR_IDLE_TIMEOUT_MS: i64 = 180_000;
const RAW_RETENTION_MS: i64 = 61_000;
const BUCKET_LEN: usize = 61;
const CERT_CHECK_INTERVAL_MS: i64 = 3_600_000;
const RESUME_HEARTBEAT_MS: i64 = 10_000;
const RESUME_GAP_MS: i64 = 20_000;
const RESUME_PAUSE_MS: i64 = 10_000;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct CertInfo {
    pub expires: i64,
    pub issuer: String,
}

#[derive(Clone, Debug)]
struct Sample {
    response_us: i64,
    timestamp_ms: i64,
}

#[derive(Clone, Debug)]
struct Aggregate {
    sum_us: i64,
    min_us: i64,
    max_us: i64,
    total_count: i64,
    success_count: i64,
}

impl Default for Aggregate {
    fn default() -> Self {
        Self {
            sum_us: 0,
            min_us: i64::MAX,
            max_us: 0,
            total_count: 0,
            success_count: 0,
        }
    }
}

impl Aggregate {
    fn add_response(&mut self, response_us: i64) {
        self.total_count += 1;
        if response_us < 0 {
            return;
        }
        self.success_count += 1;
        self.sum_us += response_us;
        if response_us < self.min_us {
            self.min_us = response_us;
        }
        if response_us > self.max_us {
            self.max_us = response_us;
        }
    }

    fn add_aggregate(&mut self, other: &Aggregate) {
        if other.total_count == 0 {
            return;
        }
        self.total_count += other.total_count;
        self.success_count += other.success_count;
        self.sum_us += other.sum_us;
        if other.success_count == 0 {
            return;
        }
        if self.min_us == i64::MAX || other.min_us < self.min_us {
            self.min_us = other.min_us;
        }
        if other.max_us > self.max_us {
            self.max_us = other.max_us;
        }
    }

    fn has_data(&self) -> bool {
        self.total_count > 0
    }

    fn avg_response(&self) -> i64 {
        if self.success_count == 0 {
            0
        } else {
            self.sum_us / self.success_count
        }
    }

    fn loss_percentage(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            let v =
                (self.total_count - self.success_count) as f64 / self.total_count as f64 * 10000.0;
            v.round() / 100.0
        }
    }

    fn to_result(&self) -> MonitorResult {
        let mut result = MonitorResult {
            avg_response: self.avg_response(),
            min_response: self.min_us,
            max_response: self.max_us,
            packet_loss: self.loss_percentage(),
            total_count: self.total_count,
            success_count: self.success_count,
            response_sum: self.sum_us,
            ..Default::default()
        };
        if self.success_count == 0 {
            result.min_response = 0;
            result.max_response = 0;
        }
        result
    }
}

#[derive(Clone, Debug)]
struct Bucket {
    minute: i32,
    filled: bool,
    stats: Aggregate,
}

impl Default for Bucket {
    fn default() -> Self {
        Self {
            minute: 0,
            filled: false,
            stats: Aggregate::default(),
        }
    }
}

#[derive(Clone)]
pub struct MonitorHistory {
    sample_count: i64,
    samples: Vec<Sample>,
    buckets: Vec<Bucket>,
}

impl Default for MonitorHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorHistory {
    pub fn new() -> Self {
        Self {
            sample_count: 0,
            samples: Vec::with_capacity(4),
            buckets: vec![Bucket::default(); BUCKET_LEN],
        }
    }

    pub fn record(&mut self, response_us: i64, timestamp_ms: i64) -> MonitorResult {
        self.add_sample(Sample {
            response_us,
            timestamp_ms,
        });
        self.result(60_000, timestamp_ms).0
    }

    fn add_sample(&mut self, sample: Sample) {
        self.sample_count += 1;
        let cutoff = sample.timestamp_ms - RAW_RETENTION_MS;
        let start = self
            .samples
            .iter()
            .position(|s| s.timestamp_ms >= cutoff)
            .unwrap_or(self.samples.len());
        if start > 0 {
            self.samples.drain(0..start);
        }
        let timestamp = sample.timestamp_ms;
        let response = sample.response_us;
        self.samples.push(sample);
        let minute = (timestamp / 1000 / 60) as i32;
        let slot = minute.rem_euclid(BUCKET_LEN as i32) as usize;
        let bucket = &mut self.buckets[slot];
        if !bucket.filled || bucket.minute != minute {
            bucket.minute = minute;
            bucket.filled = true;
            bucket.stats = Aggregate::default();
        }
        bucket.stats.add_response(response);
    }

    fn aggregate_since(&self, duration_ms: i64, now_ms: i64) -> Aggregate {
        let cutoff = now_ms - duration_ms;
        if duration_ms <= RAW_RETENTION_MS {
            let mut agg = Aggregate::default();
            for sample in &self.samples {
                if sample.timestamp_ms < cutoff {
                    continue;
                }
                agg.add_response(sample.response_us);
            }
            return agg;
        }
        let start_minute = (cutoff.div_euclid(1000)).div_euclid(60) as i32;
        let end_minute = (now_ms.div_euclid(1000)).div_euclid(60) as i32;
        let mut agg = Aggregate::default();
        for bucket in &self.buckets {
            if !bucket.filled || bucket.minute < start_minute || bucket.minute > end_minute {
                continue;
            }
            agg.add_aggregate(&bucket.stats);
        }
        agg
    }

    pub fn result(&self, duration_ms: i64, now_ms: i64) -> (MonitorResult, bool) {
        let mut agg = self.aggregate_since(duration_ms, now_ms);
        if !agg.has_data() {
            let mut latest = Aggregate::default();
            if let Some(sample) = self.samples.last() {
                latest.add_response(sample.response_us);
            }
            agg = latest;
        }
        let hour_agg = self.aggregate_since(3_600_000, now_ms);
        if !agg.has_data() {
            return (MonitorResult::default(), false);
        }
        let mut result = agg.to_result();
        if let Some(sample) = self.samples.last() {
            result.last_probe_at = sample.timestamp_ms;
        }
        result.avg_response_1h = hour_agg.avg_response();
        result.min_response_1h = hour_agg.min_us;
        result.max_response_1h = hour_agg.max_us;
        result.packet_loss_1h = hour_agg.loss_percentage();
        result.sample_count = self.sample_count;
        if hour_agg.success_count == 0 {
            result.min_response_1h = 0;
            result.max_response_1h = 0;
        }
        (result, true)
    }
}

// ---------------------------------------------------------------------------
// Resume guard
// ---------------------------------------------------------------------------

struct ResumeInner {
    stop: Option<AbortHandle>,
    last_tick_ms: i64,
    pause_until_ms: i64,
    generation: u32,
}

pub struct ResumeGuard {
    inner: Mutex<ResumeInner>,
}

impl ResumeGuard {
    fn new() -> Self {
        Self {
            inner: Mutex::new(ResumeInner {
                stop: None,
                last_tick_ms: 0,
                pause_until_ms: 0,
                generation: 0,
            }),
        }
    }

    fn start(self: &Arc<Self>) {
        let mut inner = self.inner.lock().unwrap();
        if inner.stop.is_some() {
            return;
        }
        let now = now_ms();
        inner.last_tick_ms = now;
        inner.pause_until_ms = 0;
        let weak = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(RESUME_HEARTBEAT_MS as u64)).await;
                let Some(guard) = weak.upgrade() else { break };
                let mut inner = guard.inner.lock().unwrap();
                if inner.stop.is_some() {
                    observe(&mut inner, now_ms());
                }
            }
        });
        inner.stop = Some(handle.abort_handle());
    }

    fn shutdown(&self) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(handle) = inner.stop.take() {
            handle.abort();
            inner.generation = inner.generation.wrapping_add(1);
        }
    }

    fn snapshot(&self) -> (u32, bool) {
        let mut inner = self.inner.lock().unwrap();
        if inner.stop.is_none() {
            return (inner.generation, true);
        }
        observe(&mut inner, now_ms());
        let now = inner.last_tick_ms;
        (inner.generation, now >= inner.pause_until_ms)
    }
}

fn observe(inner: &mut ResumeInner, now: i64) {
    if inner.last_tick_ms != 0 && now.saturating_sub(inner.last_tick_ms) > RESUME_GAP_MS {
        inner.pause_until_ms = now + RESUME_PAUSE_MS;
        inner.generation = inner.generation.wrapping_add(1);
    }
    inner.last_tick_ms = now;
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------

static ICMP_MODE_V4: AtomicU8 = AtomicU8::new(0);
static ICMP_MODE_V6: AtomicU8 = AtomicU8::new(0);
static ICMP_SEQUENCE: AtomicU16 = AtomicU16::new(0);

const ICMP_UNTRIED: u8 = 0;
const ICMP_RAW: u8 = 1;
const ICMP_DGRAM: u8 = 2;
const ICMP_EXEC: u8 = 3;

const NETWORK_MONITOR_USER_AGENT: &str = "Beszel-Agent/0.22.0 (+https://beszel.dev)";

const IP_VERSION_AUTO: u8 = 0;
const IP_VERSION_4: u8 = 4;
const IP_VERSION_6: u8 = 6;

fn valid_ip_version(v: u8) -> bool {
    v == IP_VERSION_AUTO || v == IP_VERSION_4 || v == IP_VERSION_6
}

fn no_address_error(ip_version: u8, host: &str) -> String {
    if ip_version == IP_VERSION_AUTO {
        format!("no address found for {host}")
    } else {
        format!("no IPv{ip_version} address for {host}")
    }
}

fn ip_matches_version(ip: &IpAddr, ip_version: u8) -> bool {
    match ip_version {
        IP_VERSION_4 => ip.is_ipv4(),
        IP_VERSION_6 => ip.is_ipv6(),
        _ => true,
    }
}

fn filter_ips(ips: Vec<IpAddr>, ip_version: u8, host: &str) -> Result<Vec<IpAddr>, String> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in ips {
        if ip_matches_version(&ip, ip_version) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(no_address_error(ip_version, host));
    }
    Ok(out)
}

fn split_zone(target: &str) -> (&str, Option<&str>) {
    match target.split_once('%') {
        Some((host, zone)) if !zone.is_empty() => (host, Some(zone)),
        _ => (target, None),
    }
}

fn lookup_error(err: &std::io::Error, ip_version: u8, host: &str) -> String {
    let message = err.to_string();
    if err.kind() == std::io::ErrorKind::TimedOut {
        return format!("DNS lookup for {host} timed out");
    }
    for marker in [
        "failed to lookup address information",
        "Name or service not known",
        "Temporary failure in name resolution",
        "nodename nor servname",
        "No address associated with hostname",
        "no such host",
    ] {
        if message.contains(marker) {
            return no_address_error(ip_version, host);
        }
    }
    format!("DNS lookup for {host} failed: {message}")
}

async fn lookup_monitor_ips(
    host: &str,
    ip_version: u8,
    deadline: Instant,
) -> Result<Vec<IpAddr>, String> {
    let (bare, _) = split_zone(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return filter_ips(vec![ip], ip_version, host);
    }
    let addrs = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        tokio::net::lookup_host((bare, 0)),
    )
    .await
    .map_err(|_| format!("DNS lookup for {host} timed out"))?
    .map_err(|e| lookup_error(&e, ip_version, host))?;
    filter_ips(addrs.map(|a| a.ip()).collect(), ip_version, host)
}

fn zone_scope_id(zone: Option<&str>) -> u32 {
    let Some(zone) = zone else { return 0 };
    if let Ok(id) = zone.parse::<u32>() {
        return id;
    }
    let Ok(name) = std::ffi::CString::new(zone) else {
        return 0;
    };
    #[cfg(windows)]
    {
        let _ = name;
        0
    }
    #[cfg(not(windows))]
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

struct FamilyResolver {
    ip_version: u8,
}

impl reqwest::dns::Resolve for FamilyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let ip_version = self.ip_version;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let deadline = Instant::now() + Duration::from_secs(30);
            let ips = lookup_monitor_ips(&host, ip_version, deadline)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[derive(Clone)]
struct ProbeContext {
    clients: HashMap<(u8, bool), reqwest::Client>,
}

impl ProbeContext {
    fn new() -> Self {
        let mut clients = HashMap::new();
        for ip_version in [IP_VERSION_AUTO, IP_VERSION_4, IP_VERSION_6] {
            for skip_tls_verify in [false, true] {
                let mut builder = http_client_builder()
                    .timeout(MAX_PROBE_TIMEOUT)
                    .dns_resolver(Arc::new(FamilyResolver { ip_version }));
                if skip_tls_verify {
                    builder = builder.danger_accept_invalid_certs(true);
                }
                let client = builder
                    .build()
                    .unwrap_or_else(|_| crate::config::http_client());
                clients.insert((ip_version, skip_tls_verify), client);
            }
        }
        Self { clients }
    }

    async fn probe(&self, config: &MonitorConfig) -> Result<i64, String> {
        if !valid_ip_version(config.ip_version) {
            return Err(format!("unknown monitor IP version: {}", config.ip_version));
        }
        match config.protocol.as_str() {
            "icmp" => monitor_icmp(&config.target, config.ip_version).await,
            "tcp" => monitor_tcp(&config.target, config.port, config.ip_version).await,
            "http" => {
                let client = &self.clients[&(config.ip_version, config.skip_tls_verify)];
                monitor_http(client, config).await
            }
            "dns" => monitor_dns(&config.target, &config.server, config.ip_version).await,
            other => Err(format!("unknown monitor protocol: {other}")),
        }
    }
}

async fn monitor_tcp(target: &str, port: u16, ip_version: u8) -> Result<i64, String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let ips = lookup_monitor_ips(target, ip_version, deadline).await?;
    let (_, zone) = split_zone(target);
    let scope_id = zone_scope_id(zone);
    let addrs: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| match ip {
            IpAddr::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, scope_id)),
            IpAddr::V4(v4) => SocketAddr::V4(std::net::SocketAddrV4::new(v4, port)),
        })
        .collect();
    let start = Instant::now();
    let mut last_err = String::new();
    for (i, addr) in addrs.iter().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            return Err(last_err.if_empty("TCP monitor timed out"));
        }
        let remaining = deadline.saturating_duration_since(now);
        let per = remaining / (addrs.len() - i) as u32;
        match tokio::time::timeout(
            per.max(Duration::from_millis(1)),
            tokio::net::TcpStream::connect(*addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                drop(stream);
                return Ok(start.elapsed().as_micros() as i64);
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "connection timed out".into(),
        }
    }
    Err(last_err.if_empty("TCP monitor failed"))
}

trait StringExt {
    fn if_empty(self, fallback: &str) -> String;
}
impl StringExt for String {
    fn if_empty(self, fallback: &str) -> String {
        if self.is_empty() {
            fallback.to_string()
        } else {
            self
        }
    }
}

fn http_status_accepted(spec: &str, code: u16) -> bool {
    if spec.is_empty() {
        return code < 400;
    }
    for entry in spec.split(',') {
        let entry = entry.trim();
        let (low, high, is_range) = match entry.split_once('-') {
            Some((low, high)) => (low, high, true),
            None => (entry, entry, false),
        };
        let Ok(first) = low.trim().parse::<i64>() else {
            continue;
        };
        let last = if is_range {
            let Ok(last) = high.trim().parse::<i64>() else {
                continue;
            };
            last
        } else {
            first
        };
        if i64::from(code) >= first && i64::from(code) <= last {
            return true;
        }
    }
    false
}

async fn monitor_http(client: &reqwest::Client, config: &MonitorConfig) -> Result<i64, String> {
    if config.ip_version != IP_VERSION_AUTO {
        if let Ok(parsed) = url::Url::parse(&config.target) {
            if let Some(host) = parsed.host_str() {
                let bare = host.trim_start_matches('[').trim_end_matches(']');
                if let Ok(ip) = bare.parse::<IpAddr>() {
                    if !ip_matches_version(&ip, config.ip_version) {
                        return Err(no_address_error(config.ip_version, bare));
                    }
                }
            }
        }
    }
    let start = Instant::now();
    let response = client
        .get(&config.target)
        .header(reqwest::header::USER_AGENT, NETWORK_MONITOR_USER_AGENT)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status();
    drop(response);
    if !http_status_accepted(&config.status_codes, status.as_u16()) {
        let reason = status.canonical_reason().unwrap_or("");
        let status_line = if reason.is_empty() {
            format!("{}", status.as_u16())
        } else {
            format!("{} {}", status.as_u16(), reason)
        };
        return Err(format!("HTTP error: {status_line}"));
    }
    Ok(start.elapsed().as_micros() as i64)
}

async fn monitor_dns(target: &str, server: &str, ip_version: u8) -> Result<i64, String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let start = Instant::now();
    if server.is_empty() {
        lookup_monitor_ips(target, ip_version, deadline).await?;
        return Ok(start.elapsed().as_micros() as i64);
    }
    if let Ok(ip) = target.parse::<IpAddr>() {
        filter_ips(vec![ip], ip_version, target)?;
        return Ok(start.elapsed().as_micros() as i64);
    }
    let (host, port) = split_host_port(server, 53);
    let server_ip = {
        if let Ok(ip) = host.parse::<IpAddr>() {
            ip
        } else {
            let addrs = tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| "DNS server lookup timed out".to_string())?
            .map_err(|e| e.to_string())?
            .collect::<Vec<_>>();
            addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| addrs.first())
                .ok_or_else(|| "DNS server did not resolve".to_string())?
                .ip()
        }
    };
    let dest = SocketAddr::new(server_ip, port);
    let qtypes: &[u16] = match ip_version {
        IP_VERSION_4 => &[1],
        IP_VERSION_6 => &[28],
        _ => &[1, 28],
    };
    for &qtype in qtypes {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("DNS query timed out".into());
        }
        let query = build_dns_query(target, qtype)?;
        let bind_addr = if dest.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| e.to_string())?;
        sock.connect(dest).await.map_err(|e| e.to_string())?;
        sock.send(&query).await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 2048];
        match tokio::time::timeout(remaining, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if n >= 12 => {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let qid = u16::from_be_bytes([query[0], query[1]]);
                let flags = u16::from_be_bytes([buf[2], buf[3]]);
                let rcode = flags & 0x000f;
                let ancount = u16::from_be_bytes([buf[6], buf[7]]);
                if id == qid && (flags & 0x8000) != 0 && rcode == 0 && ancount > 0 {
                    return Ok(start.elapsed().as_micros() as i64);
                }
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => {}
        }
    }
    Err(no_address_error(ip_version, target))
}

fn split_host_port(input: &str, default_port: u16) -> (String, u16) {
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return (addr.ip().to_string(), addr.port());
    }
    if input.matches(':').count() == 1 {
        if let Some((h, p)) = input.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
    }
    (input.to_string(), default_port)
}

fn build_dns_query(target: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut id_bytes = [0u8; 2];
    getrandom::fill(&mut id_bytes).map_err(|e| e.to_string())?;
    let id = u16::from_ne_bytes(id_bytes);
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let name = target.trim_end_matches('.');
    if name.is_empty() {
        return Err("empty DNS name".into());
    }
    for label in name.split('.') {
        if label.len() > 63 {
            return Err("DNS label too long".into());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

async fn monitor_icmp(target: &str, ip_version: u8) -> Result<i64, String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let ips = lookup_monitor_ips(target, ip_version, deadline).await?;
    let ip = if ip_version == IP_VERSION_6 {
        ips[0]
    } else {
        ips.iter()
            .find(|ip| ip.is_ipv4())
            .copied()
            .unwrap_or(ips[0])
    };
    let (_, zone) = split_zone(target);
    let scope_id = zone_scope_id(zone);
    let is_v6 = ip.is_ipv6();
    let mode_static = if is_v6 { &ICMP_MODE_V6 } else { &ICMP_MODE_V4 };
    let mut mode = mode_static.load(Ordering::SeqCst);
    if mode == ICMP_UNTRIED {
        mode = detect_icmp_mode(is_v6);
        mode_static.store(mode, Ordering::SeqCst);
    }
    match mode {
        ICMP_RAW | ICMP_DGRAM => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let result = tokio::task::spawn_blocking(move || {
                native_icmp_probe(ip, scope_id, mode == ICMP_RAW, remaining)
            })
            .await
            .map_err(|e| e.to_string())?;
            match result {
                Ok(us) => Ok(us),
                Err(_) if !is_v6 => return monitor_icmp_exec(target, false).await,
                Err(e) => Err(e),
            }
        }
        ICMP_EXEC => monitor_icmp_exec(target, is_v6).await,
        _ => Err("unsupported ICMP mode".into()),
    }
}

#[cfg(not(windows))]
fn icmp_sockets_denied(raw_errno: i32, dgram_errno: i32) -> bool {
    let denied = |e: i32| e == libc::EPERM || e == libc::EACCES;
    denied(raw_errno) && denied(dgram_errno)
}

fn detect_icmp_mode(is_v6: bool) -> u8 {
    #[cfg(windows)]
    {
        let _ = is_v6;
        ICMP_EXEC
    }
    #[cfg(not(windows))]
    {
        detect_icmp_mode_unix(is_v6)
    }
}

#[cfg(not(windows))]
fn detect_icmp_mode_unix(is_v6: bool) -> u8 {
    unsafe {
        let domain = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };
        let proto = if is_v6 {
            libc::IPPROTO_ICMPV6
        } else {
            libc::IPPROTO_ICMP
        };
        let raw = libc::socket(domain, libc::SOCK_RAW, proto);
        if raw >= 0 {
            libc::close(raw);
            return ICMP_RAW;
        }
        let raw_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let dgram = libc::socket(domain, libc::SOCK_DGRAM, proto);
        if dgram >= 0 {
            libc::close(dgram);
            return ICMP_DGRAM;
        }
        let dgram_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if icmp_sockets_denied(raw_errno, dgram_errno) {
            log::warn!(
                "ICMP sockets not permitted, using ping command family={} gid={} help=https://beszel.dev/guide/network-monitors#icmp",
                if is_v6 { "IPv6" } else { "IPv4" },
                libc::getgid()
            );
        }
    }
    ICMP_EXEC
}

#[cfg(not(windows))]
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(not(windows))]
fn build_echo_packet(is_v6: bool, id: u16, seq: u16, token: &[u8; 16]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(24);
    packet.push(if is_v6 { 128 } else { 8 });
    packet.push(0);
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(token);
    if !is_v6 {
        let c = checksum(&packet);
        packet[2..4].copy_from_slice(&c.to_be_bytes());
    }
    packet
}

#[cfg(not(windows))]
fn native_icmp_probe(
    ip: IpAddr,
    scope_id: u32,
    raw: bool,
    timeout: Duration,
) -> Result<i64, String> {
    let is_v6 = ip.is_ipv6();
    let family = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };
    let sock_type = if raw {
        libc::SOCK_RAW
    } else {
        libc::SOCK_DGRAM
    };
    let proto = if is_v6 {
        libc::IPPROTO_ICMPV6
    } else {
        libc::IPPROTO_ICMP
    };
    let fd = unsafe { libc::socket(family, sock_type, proto) };
    if fd < 0 {
        return Err("create ICMP socket failed".into());
    }
    let result = (|| {
        let local_port = if raw {
            (std::process::id() & 0xffff) as u16
        } else {
            // bind to ephemeral port so we can use the assigned ping-socket id
            let rc = if is_v6 {
                let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                addr.sin6_family = libc::AF_INET6 as _;
                unsafe {
                    libc::bind(
                        fd,
                        &addr as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in6>() as u32,
                    )
                }
            } else {
                let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                addr.sin_family = libc::AF_INET as _;
                unsafe {
                    libc::bind(
                        fd,
                        &addr as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as u32,
                    )
                }
            };
            if rc != 0 {
                return Err("bind ICMP socket failed".into());
            }
            let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if unsafe {
                libc::getsockname(fd, &mut addr as *mut _ as *mut libc::sockaddr, &mut len)
            } != 0
            {
                return Err("getsockname failed".into());
            }
            if is_v6 {
                let a = unsafe { &*(&addr as *const _ as *const libc::sockaddr_in6) };
                u16::from_be(a.sin6_port)
            } else {
                let a = unsafe { &*(&addr as *const _ as *const libc::sockaddr_in) };
                u16::from_be(a.sin_port)
            }
        };
        let seq = ICMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut token = [0u8; 16];
        getrandom::fill(&mut token).map_err(|e| e.to_string())?;
        let packet = build_echo_packet(is_v6, local_port, seq, &token);
        let start = Instant::now();

        let sent = unsafe {
            if is_v6 {
                let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
                addr.sin6_family = libc::AF_INET6 as _;
                if let IpAddr::V6(v6) = ip {
                    addr.sin6_addr.s6_addr = v6.octets();
                }
                addr.sin6_scope_id = scope_id;
                libc::sendto(
                    fd,
                    packet.as_ptr() as *const _,
                    packet.len(),
                    0,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as u32,
                )
            } else {
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as _;
                if let IpAddr::V4(v4) = ip {
                    addr.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                }
                libc::sendto(
                    fd,
                    packet.as_ptr() as *const _,
                    packet.len(),
                    0,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            }
        };
        if sent < 0 {
            return Err("ICMP send failed".into());
        }
        let mut buf = [0u8; 1500];
        loop {
            let now = Instant::now();
            let Some(remaining) = timeout.checked_sub(now.duration_since(start)) else {
                return Err("ICMP timed out".into());
            };
            if remaining.is_zero() {
                return Err("ICMP timed out".into());
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis().min(3000) as i32) };
            if prc <= 0 {
                if Instant::now().duration_since(start) >= timeout {
                    return Err("ICMP timed out".into());
                }
                continue;
            }
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
            if n < 0 {
                return Err("ICMP recv failed".into());
            }
            let n = n as usize;
            let offset = if raw && !is_v6 {
                if n < 20 {
                    continue;
                }
                ((buf[0] & 0x0f) as usize) * 4
            } else {
                0
            };
            if n < offset + 8 + 16 {
                continue;
            }
            let reply = &buf[offset..n];
            let expected_type = if is_v6 { 129 } else { 0 };
            if reply[0] != expected_type || reply[1] != 0 {
                continue;
            }
            let rid = u16::from_be_bytes([reply[4], reply[5]]);
            let rseq = u16::from_be_bytes([reply[6], reply[7]]);
            if rid == local_port && rseq == seq && &reply[8..24] == token {
                return Ok(start.elapsed().as_micros() as i64);
            }
        }
    })();
    unsafe { libc::close(fd) };
    result
}

fn ping_time_value(output: &str) -> Option<String> {
    let bytes = output.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'=' && bytes[i] != b'<' {
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == start {
            continue;
        }
        if j < bytes.len() && (bytes[j] == b'.' || bytes[j] == b',') {
            let frac = j + 1;
            let mut k = frac;
            while k < bytes.len() && bytes[k].is_ascii_digit() {
                k += 1;
            }
            if k > frac {
                j = k;
            }
        }
        let value = &output[start..j];
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if output[j..].len() >= 2 && output[j..j + 2].eq_ignore_ascii_case("ms") {
            let after = bytes.get(j + 2);
            if after
                .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                .unwrap_or(true)
            {
                return Some(value.replace(',', "."));
            }
        }
    }
    None
}

#[cfg(windows)]
fn native_icmp_probe(
    _ip: IpAddr,
    _scope_id: u32,
    _raw: bool,
    _timeout: Duration,
) -> Result<i64, String> {
    Err("native ICMP is not supported on Windows".to_string())
}

fn parse_ping_response(output: &str) -> Result<i64, String> {
    let raw = ping_time_value(output)
        .ok_or_else(|| "ping output contains no round-trip time".to_string())?;
    let ms: f64 = raw
        .parse()
        .map_err(|_| "invalid round-trip time in ping output".to_string())?;
    if !ms.is_finite() || ms < 0.0 || ms >= (i64::MAX as f64) / 1000.0 {
        return Err("invalid round-trip time in ping output".into());
    }
    Ok((ms * 1000.0).round() as i64)
}

async fn monitor_icmp_exec(target: &str, is_v6: bool) -> Result<i64, String> {
    let family = if is_v6 { "-6" } else { "-4" };
    let (program, args): (&str, Vec<&str>) = if cfg!(windows) {
        ("ping", vec![family, "-n", "1", "-w", "3000", target])
    } else if cfg!(target_os = "macos") && is_v6 {
        ("ping6", vec!["-n", "-c", "1", target])
    } else if cfg!(target_os = "macos") {
        ("ping", vec!["-n", "-c", "1", target])
    } else {
        ("ping", vec![family, "-n", "-c", "1", target])
    };
    let output = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new(program)
            .kill_on_drop(true)
            .args(&args)
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| "ping failed: command timed out".to_string())?
    .map_err(|e| format!("ping failed: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim().lines().next().unwrap_or("");
        if msg.is_empty() {
            return Err(format!("ping failed: {}", output.status));
        }
        return Err(format!("ping failed: {}: {msg}", output.status));
    }
    parse_ping_response(&String::from_utf8_lossy(&output.stdout))
}

// ---------------------------------------------------------------------------
// TLS certificate check
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoCertVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn cert_check_enabled(config: &MonitorConfig) -> bool {
    config.protocol == "http"
        && config.target.len() > 8
        && config.target[..8].eq_ignore_ascii_case("https://")
}

async fn check_cert(target: &str, ip_version: u8) -> Result<CertInfo, String> {
    let parsed = url::Url::parse(target).map_err(|e| e.to_string())?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(format!(
            "certificate check requires an https target: {target}"
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("missing host in target: {target}"))?
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let deadline = Instant::now() + MAX_PROBE_TIMEOUT;
    let ips = lookup_monitor_ips(&host, ip_version, deadline).await?;
    let mut tcp = None;
    let mut last_err = String::new();
    for ip in ips {
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "certificate connection timed out".to_string(),
        }
    }
    let tcp = tcp.ok_or_else(|| last_err.if_empty("certificate connection failed"))?;
    let _ = crate::tls_provider().install_default();
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(crate::tls_provider()))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoCertVerification))
    .with_no_client_auth();
    config.enable_sni = true;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
    let stream = tokio::time::timeout(MAX_PROBE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let (_, connection) = stream.get_ref();
    let certs = connection
        .peer_certificates()
        .ok_or_else(|| "no peer certificates".to_string())?;
    let leaf = certs
        .first()
        .ok_or_else(|| "no peer certificates".to_string())?;
    parse_x509_leaf(leaf.as_ref())
}

fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let first = data[1];
    let (len, header) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if data.len() < header + len {
        return None;
    }
    Some((tag, &data[header..header + len], header + len))
}

fn tlv_children(data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (tag, content, used) = read_tlv(&data[pos..])?;
        out.push((tag, content));
        pos += used;
    }
    Some(out)
}

fn parse_time_to_unix_ms(tag: u8, content: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(content).ok()?;
    let s = s.trim();
    let (year, rest) = if tag == 0x17 {
        if s.len() < 12 {
            return None;
        }
        let yy: i32 = s[0..2].parse().ok()?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
    } else if tag == 0x18 {
        if s.len() < 14 {
            return None;
        }
        let yyyy: i32 = s[0..4].parse().ok()?;
        (yyyy, &s[4..])
    } else {
        return None;
    };
    let month: i32 = rest.get(0..2)?.parse().ok()?;
    let day: i32 = rest.get(2..4)?.parse().ok()?;
    let hour: i32 = rest.get(4..6)?.parse().ok()?;
    let min: i32 = rest.get(6..8)?.parse().ok()?;
    let sec: i32 = rest.get(8..10)?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    let unix_secs = days * 86400 + hour as i64 * 3600 + min as i64 * 60 + sec as i64;
    Some(unix_secs * 1000)
}

fn days_from_civil(year: i32, month: i32, day: i32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month as i64) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_issuer_cn(issuer: &[u8]) -> String {
    let Some(rdns) = tlv_children(issuer) else {
        return String::new();
    };
    for (tag, set_content) in rdns {
        if tag != 0x31 {
            continue;
        }
        let Some(attrs) = tlv_children(set_content) else {
            continue;
        };
        for (t, seq_content) in attrs {
            if t != 0x30 {
                continue;
            }
            let Some(parts) = tlv_children(seq_content) else {
                continue;
            };
            if parts.len() < 2 {
                continue;
            }
            if parts[0].0 == 0x06 && parts[0].1 == [0x55, 0x04, 0x03] {
                return String::from_utf8_lossy(parts[1].1).to_string();
            }
        }
    }
    String::new()
}

fn parse_x509_leaf(der: &[u8]) -> Result<CertInfo, String> {
    let (tag, cert_content, _) = read_tlv(der).ok_or_else(|| "invalid certificate".to_string())?;
    if tag != 0x30 {
        return Err("invalid certificate".into());
    }
    let cert_children =
        tlv_children(cert_content).ok_or_else(|| "invalid certificate".to_string())?;
    let tbs_content = cert_children
        .first()
        .filter(|(t, _)| *t == 0x30)
        .map(|(_, c)| *c)
        .ok_or_else(|| "invalid certificate".to_string())?;
    let tbs = tlv_children(tbs_content).ok_or_else(|| "invalid certificate".to_string())?;
    let mut idx = 0;
    if tbs.first().map(|(t, _)| *t == 0xa0).unwrap_or(false) {
        idx = 1;
    }
    // serial, signature, issuer, validity
    if tbs.len() < idx + 4 {
        return Err("invalid certificate".into());
    }
    let issuer = tbs[idx + 2].1;
    let validity = tbs[idx + 3].1;
    let validity_children =
        tlv_children(validity).ok_or_else(|| "invalid certificate validity".to_string())?;
    let not_after = validity_children
        .get(1)
        .and_then(|(t, c)| parse_time_to_unix_ms(*t, c))
        .ok_or_else(|| "invalid certificate expiration".to_string())?;
    let issuer_cn = parse_issuer_cn(issuer);
    Ok(CertInfo {
        expires: not_after,
        issuer: issuer_cn,
    })
}

// ---------------------------------------------------------------------------
// Tasks and manager
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CertState {
    cert: Option<CertInfo>,
    unsent: bool,
    checking: bool,
    next_check_ms: i64,
}

struct MonitorRun {
    result_tx: tokio::sync::watch::Sender<Option<Option<MonitorResult>>>,
}

impl MonitorRun {
    fn new() -> Self {
        let (tx, _) = tokio::sync::watch::channel(None);
        Self { result_tx: tx }
    }
}

#[derive(Default)]
struct InflightState {
    run: Option<Arc<MonitorRun>>,
}

struct RunGuard {
    task: Arc<MonitorTask>,
    run: Arc<MonitorRun>,
    done: bool,
}

impl RunGuard {
    fn publish(mut self, result: Option<MonitorResult>) {
        self.done = true;
        self.run.result_tx.send_replace(Some(result));
        let mut state = self.task.state.lock().unwrap();
        if let Some(current) = &state.run {
            if Arc::ptr_eq(current, &self.run) {
                state.run = None;
            }
        }
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let _ = self.run.result_tx.send_replace(Some(None));
        let mut state = self.task.state.lock().unwrap();
        if let Some(current) = &state.run {
            if Arc::ptr_eq(current, &self.run) {
                state.run = None;
            }
        }
    }
}

struct MonitorTask {
    config: MonitorConfig,
    history: Mutex<MonitorHistory>,
    cert: Mutex<CertState>,
    state: Mutex<InflightState>,
    resume: Arc<ResumeGuard>,
    alive: AtomicBool,
    abort: Mutex<Option<AbortHandle>>,
}

impl MonitorTask {
    fn new(config: MonitorConfig, resume: Arc<ResumeGuard>) -> Arc<Self> {
        Arc::new(Self {
            config,
            history: Mutex::new(MonitorHistory::new()),
            cert: Mutex::new(CertState::default()),
            state: Mutex::new(InflightState::default()),
            resume,
            alive: AtomicBool::new(true),
            abort: Mutex::new(None),
        })
    }

    fn cancel(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(handle) = self.abort.lock().unwrap().take() {
            handle.abort();
        }
    }

    async fn run_probe(self: &Arc<Self>, probe: &ProbeContext) -> Option<MonitorResult> {
        if !self.alive.load(Ordering::SeqCst) {
            return None;
        }
        let run = loop {
            let existing = {
                let state = self.state.lock().unwrap();
                state.run.clone()
            };
            if let Some(run) = existing {
                return wait_for_run(run).await;
            }
            let candidate = Arc::new(MonitorRun::new());
            let mut state = self.state.lock().unwrap();
            if state.run.is_none() {
                state.run = Some(candidate.clone());
                break candidate;
            }
        };
        let guard = RunGuard {
            task: self.clone(),
            run,
            done: false,
        };
        let generation = self.resume.snapshot().0;
        let result = probe.probe(&self.config).await;
        let current_generation = self.resume.snapshot().0;
        let alive = self.alive.load(Ordering::SeqCst);
        let recorded = if alive && generation == current_generation {
            let response_us = match result {
                Ok(us) => us,
                Err(err) => {
                    log::warn!(
                        "monitor failed: err={err} target={} protocol={}",
                        self.config.target,
                        self.config.protocol
                    );
                    -1
                }
            };
            let now = now_ms();
            let result = self.history.lock().unwrap().record(response_us, now);
            Some(result)
        } else {
            None
        };
        guard.publish(recorded.clone());
        if alive {
            recorded
        } else {
            None
        }
    }

    async fn refresh_cert(&self) {
        if !cert_check_enabled(&self.config) {
            return;
        }
        {
            let mut cert = self.cert.lock().unwrap();
            if cert.checking || now_ms() < cert.next_check_ms {
                return;
            }
            cert.checking = true;
        }
        let info = check_cert(&self.config.target, self.config.ip_version).await;
        let mut cert = self.cert.lock().unwrap();
        cert.checking = false;
        if !self.alive.load(Ordering::SeqCst) {
            return;
        }
        cert.next_check_ms = now_ms() + CERT_CHECK_INTERVAL_MS;
        match info {
            Ok(info) => {
                cert.cert = Some(info);
                cert.unsent = true;
            }
            Err(err) => {
                log::warn!(
                    "certificate check failed: err={err} target={}",
                    self.config.target
                );
            }
        }
    }

    fn cert_info(&self) -> Option<CertInfo> {
        self.cert.lock().unwrap().cert.clone()
    }

    fn take_unsent_cert(&self) -> Option<CertInfo> {
        let mut cert = self.cert.lock().unwrap();
        if !cert.unsent {
            return None;
        }
        cert.unsent = false;
        cert.cert.clone()
    }
}

async fn wait_for_run(run: Arc<MonitorRun>) -> Option<MonitorResult> {
    let mut rx = run.result_tx.subscribe();
    loop {
        let current = rx.borrow().clone();
        if let Some(result) = current {
            return result;
        }
        if rx.changed().await.is_err() {
            return None;
        }
    }
}

struct Shared {
    probe: ProbeContext,
    resume: Arc<ResumeGuard>,
    last_hub_request_ms: AtomicI64,
}

impl Shared {
    fn hub_idle(&self) -> bool {
        let last = self.last_hub_request_ms.load(Ordering::SeqCst);
        now_ms().saturating_sub(last) >= MONITOR_IDLE_TIMEOUT_MS
    }
}

struct TaskSnapshot {
    history: MonitorHistory,
    cert: Option<CertInfo>,
}

pub struct MonitorManager {
    tasks: Mutex<HashMap<String, Arc<MonitorTask>>>,
    shared: Arc<Shared>,
}

impl Default for MonitorManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorManager {
    pub fn new() -> Self {
        Self {
            tasks: Mutex::new(HashMap::new()),
            shared: Arc::new(Shared {
                probe: ProbeContext::new(),
                resume: Arc::new(ResumeGuard::new()),
                last_hub_request_ms: AtomicI64::new(0),
            }),
        }
    }

    pub fn mark_hub_request(&self) {
        self.shared
            .last_hub_request_ms
            .store(now_ms(), Ordering::SeqCst);
    }

    fn snapshot_task(task: &MonitorTask) -> TaskSnapshot {
        TaskSnapshot {
            history: task.history.lock().unwrap().clone(),
            cert: task.cert_info(),
        }
    }

    fn new_task_from_existing(
        &self,
        config: MonitorConfig,
        existing: Option<(&Arc<MonitorTask>, TaskSnapshot)>,
    ) -> Arc<MonitorTask> {
        let task = MonitorTask::new(config, self.shared.resume.clone());
        if let Some((old, snapshot)) = existing {
            *task.history.lock().unwrap() = snapshot.history;
            if task.config.target == old.config.target {
                if let Some(cert) = snapshot.cert {
                    task.cert.lock().unwrap().cert = Some(cert);
                }
            }
        }
        task
    }

    fn sync_monitors(&self, configs: &[MonitorConfig]) {
        let mut new_keys: HashMap<String, MonitorConfig> = HashMap::new();
        for cfg in configs {
            if cfg.id.is_empty() {
                continue;
            }
            new_keys.insert(cfg.id.clone(), cfg.clone());
        }
        let mut tasks = self.tasks.lock().unwrap();
        let old_keys: Vec<String> = tasks.keys().cloned().collect();
        for key in old_keys {
            if !new_keys.contains_key(&key) {
                if let Some(task) = tasks.remove(&key) {
                    task.cancel();
                }
            }
        }
        for (key, cfg) in new_keys {
            let existing = tasks.get(&key).cloned();
            if let Some(task) = &existing {
                if task.config == cfg {
                    continue;
                }
                let snapshot = Self::snapshot_task(task);
                task.cancel();
                let new_task = self.new_task_from_existing(cfg, Some((task, snapshot)));
                self.shared.resume.start();
                tasks.insert(key, new_task.clone());
                self.start_monitor(new_task);
            } else {
                let new_task = self.new_task_from_existing(cfg, None);
                self.shared.resume.start();
                tasks.insert(key, new_task.clone());
                self.start_monitor(new_task);
            }
        }
        if tasks.is_empty() {
            self.shared.resume.shutdown();
        }
    }

    async fn upsert_monitor(
        &self,
        config: MonitorConfig,
        run_now: bool,
    ) -> Result<Option<MonitorResult>, String> {
        if config.id.is_empty() {
            return Err("missing monitor ID".into());
        }
        let existing_task = {
            let tasks = self.tasks.lock().unwrap();
            tasks.get(&config.id).cloned()
        };
        if let Some(task) = existing_task {
            if task.config == config {
                if !run_now {
                    return Ok(None);
                }
                return Ok(self.run_now(&task).await);
            }
            let snapshot = Self::snapshot_task(&task);
            task.cancel();
            let new_task = self.new_task_from_existing(config, Some((&task, snapshot)));
            self.tasks
                .lock()
                .unwrap()
                .insert(new_task.config.id.clone(), new_task.clone());
            self.shared.resume.start();
            if run_now {
                let result = self.run_now(&new_task).await;
                self.start_monitor(new_task);
                return Ok(result);
            }
            self.start_monitor(new_task);
            return Ok(None);
        }
        let new_task = self.new_task_from_existing(config, None);
        let id = new_task.config.id.clone();
        self.tasks.lock().unwrap().insert(id, new_task.clone());
        self.shared.resume.start();
        if run_now {
            let result = self.run_now(&new_task).await;
            self.start_monitor(new_task);
            return Ok(result);
        }
        self.start_monitor(new_task);
        Ok(None)
    }

    fn delete_monitor(&self, id: &str) {
        if id.is_empty() {
            return;
        }
        let mut tasks = self.tasks.lock().unwrap();
        if let Some(task) = tasks.remove(id) {
            task.cancel();
        }
        if tasks.is_empty() {
            self.shared.resume.shutdown();
        }
    }

    pub async fn handle_sync_request(
        &self,
        req: &MonitorSyncRequest,
    ) -> Result<Option<MonitorResult>, String> {
        match req.action {
            0 => {
                self.sync_monitors(&req.configs);
                Ok(None)
            }
            1 => self.upsert_monitor(req.config.clone(), req.run_now).await,
            2 => {
                if req.config.id.is_empty() {
                    return Err("missing monitor ID for delete".into());
                }
                self.delete_monitor(&req.config.id);
                Ok(()).map(|_| None)
            }
            other => Err(format!("unknown monitor sync action: {other}")),
        }
    }

    fn start_monitor(&self, task: Arc<MonitorTask>) {
        let shared = self.shared.clone();
        let interval = {
            let secs = task.config.interval as u64;
            let d = Duration::from_secs(secs.max(1));
            if d < Duration::from_secs(1) {
                Duration::from_secs(30)
            } else if secs == 0 {
                Duration::from_secs(30)
            } else {
                d
            }
        };
        let interval = if task.config.interval == 0 {
            Duration::from_secs(30)
        } else {
            interval
        };
        let interval_ms = interval.as_millis() as i64;
        let mut delay_ms = if interval_ms > 0 {
            let mut buf = [0u8; 8];
            if getrandom::fill(&mut buf).is_ok() {
                (u64::from_ne_bytes(buf) % interval_ms as u64) as i64
            } else {
                0
            }
        } else {
            0
        };
        if delay_ms < interval_ms / 2 {
            delay_ms += interval_ms / 2;
        }
        let task_for_spawn = task.clone();
        let handle = tokio::spawn(async move {
            let task_arc = task_for_spawn;
            let run_once = {
                let task = task_arc.clone();
                let shared = shared.clone();
                async move {
                    if shared.hub_idle() {
                        return;
                    }
                    let (_, allowed) = task.resume.snapshot();
                    if !allowed {
                        return;
                    }
                    let _ = task.run_probe(&shared.probe).await;
                    task.refresh_cert().await;
                }
            };
            tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
            if !task_arc.alive.load(Ordering::SeqCst) {
                return;
            }
            run_once.await;
            loop {
                tokio::time::sleep(interval).await;
                if !task_arc.alive.load(Ordering::SeqCst) {
                    return;
                }
                let task = task_arc.clone();
                let shared = shared.clone();
                let _ = task.run_probe(&shared.probe).await;
                task.refresh_cert().await;
            }
        });
        *task.abort.lock().unwrap() = Some(handle.abort_handle());
    }

    async fn run_now(&self, task: &Arc<MonitorTask>) -> Option<MonitorResult> {
        let (mut result, _) = tokio::join!(task.run_probe(&self.shared.probe), task.refresh_cert());
        if let Some(ref mut result) = result {
            result.cert_expires = task.cert_info().map(|c| c.expires);
            result.cert_issuer = task.cert_info().map(|c| c.issuer);
        }
        result
    }

    pub async fn get_results(&self, duration_ms: u16) -> HashMap<String, MonitorResult> {
        let tasks: Vec<Arc<MonitorTask>> = self.tasks.lock().unwrap().values().cloned().collect();
        let now = now_ms();
        let mut results = HashMap::new();
        for task in tasks {
            let (mut result, ok) = task.history.lock().unwrap().result(duration_ms as i64, now);
            if !ok {
                continue;
            }
            if duration_ms == crate::DEFAULT_DATA_CACHE_TIME_MS {
                if let Some(cert) = task.take_unsent_cert() {
                    result.cert_expires = Some(cert.expires);
                    result.cert_issuer = Some(cert.issuer);
                }
            }
            results.insert(task.config.id.clone(), result);
        }
        results
    }

    pub fn stop(&self) {
        let mut tasks = self.tasks.lock().unwrap();
        for (_, task) in tasks.drain() {
            task.cancel();
        }
        self.shared.resume.shutdown();
    }
}

pub fn sync_response_value(result: Option<MonitorResult>) -> Value {
    // Go's SyncResponse.Result is a struct with omitempty, which CBOR
    // still encodes (zero result) — the hub expects key 0 present.
    Value::Map(vec![(
        Value::Integer(0.into()),
        result.unwrap_or_default().to_value(),
    )])
}

// Keep resolve_host used (helper intended for probes).
#[allow(dead_code)]
fn _resolve(host: &str, port: u16) -> Option<IpAddr> {
    resolve_host(host, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_window_and_hour_aggregation() {
        let mut h = MonitorHistory::new();
        let now = 10_000_000i64;
        h.record(1000, now - 120_000);
        h.record(10, now - 30_000);
        h.record(21, now - 20_000);
        h.record(-1, now - 10_000);
        let (result, ok) = h.result(60_000, now);
        assert!(ok);
        assert_eq!(result.sample_count, 4);
        assert_eq!(result.total_count, 3);
        assert_eq!(result.success_count, 2);
        assert_eq!(result.response_sum, 31);
        assert_eq!(result.avg_response, 15);
        assert_eq!(result.packet_loss, 33.33);
        assert_eq!(result.avg_response_1h, 1031 / 3);
        assert_eq!(result.min_response_1h, 10);
        assert_eq!(result.max_response_1h, 1000);
    }

    #[test]
    fn history_falls_back_to_latest_sample() {
        let mut h = MonitorHistory::new();
        h.record(42, 1_000_000);
        let (result, ok) = h.result(1000, 1_300_000);
        assert!(ok);
        assert_eq!(result.avg_response, 42);
        assert_eq!(result.last_probe_at, 1_000_000);
    }

    #[test]
    fn http_status_spec() {
        assert!(http_status_accepted("", 200));
        assert!(http_status_accepted("", 302));
        assert!(!http_status_accepted("", 404));
        assert!(http_status_accepted("200-299,401", 204));
        assert!(http_status_accepted("200-299,401", 401));
        assert!(!http_status_accepted("200-299,401", 404));
        assert!(http_status_accepted(" 200 - 299 , 401 ", 401));
        assert!(!http_status_accepted("bogus", 200));
        assert!(!http_status_accepted("299-200", 250));
        assert!(http_status_accepted("404", 404));
    }

    #[test]
    fn ip_version_filtering() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            filter_ips(vec![v6, v4], IP_VERSION_4, "example.com").unwrap(),
            vec![v4]
        );
        assert_eq!(
            filter_ips(vec![v4], IP_VERSION_6, "example.com").unwrap_err(),
            "no IPv6 address for example.com"
        );
        assert_eq!(
            filter_ips(vec![], IP_VERSION_AUTO, "example.com").unwrap_err(),
            "no address found for example.com"
        );
        assert!(valid_ip_version(0));
        assert!(valid_ip_version(4));
        assert!(valid_ip_version(6));
        assert!(!valid_ip_version(5));
        assert_eq!(split_zone("fe80::1%eth0"), ("fe80::1", Some("eth0")));
        assert_eq!(split_zone("example.com"), ("example.com", None));
    }

    #[cfg(not(windows))]
    #[test]
    fn icmp_permission_detection() {
        assert!(icmp_sockets_denied(libc::EPERM, libc::EACCES));
        assert!(!icmp_sockets_denied(libc::EPERM, libc::EPROTONOSUPPORT));
        assert!(!icmp_sockets_denied(0, libc::EPERM));
    }

    #[test]
    fn ping_output_parser() {
        assert_eq!(
            parse_ping_response("rtt min/avg/max = 0.123 ms").unwrap(),
            123
        );
        assert_eq!(parse_ping_response("time<1ms").unwrap(), 1000);
        assert!(parse_ping_response("no rtt").is_err());
    }

    #[test]
    fn x509_parser_reads_expiry_and_issuer() {
        // minimal self-signed-shaped TBS: version, serial, algorithm, issuer, validity
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 128 {
                out.push(content.len() as u8);
            } else if content.len() < 256 {
                out.push(0x81);
                out.push(content.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(content.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(content);
            out
        }
        let oid = tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn = tlv(0x0c, b"Test CA");
        let mut attr = oid;
        attr.extend_from_slice(&cn);
        let seq = tlv(0x30, &attr);
        let set = tlv(0x31, &seq);
        let issuer = tlv(0x30, &set);
        let nb = tlv(0x17, b"240101000000Z");
        let na = tlv(0x17, b"250101000000Z");
        let mut validity_content = nb;
        validity_content.extend_from_slice(&na);
        let validity = tlv(0x30, &validity_content);
        let mut tbs_content = tlv(0xa0, &tlv(0x02, &[1]));
        tbs_content.extend_from_slice(&tlv(0x02, &[2]));
        tbs_content.extend_from_slice(&tlv(0x30, &[]));
        tbs_content.extend_from_slice(&issuer);
        tbs_content.extend_from_slice(&validity);
        let tbs = tlv(0x30, &tbs_content);
        let mut cert_content = tbs;
        cert_content.extend_from_slice(&tlv(0x30, &[]));
        cert_content.extend_from_slice(&tlv(0x03, &[0]));
        let cert = tlv(0x30, &cert_content);
        let info = parse_x509_leaf(&cert).unwrap();
        assert_eq!(info.issuer, "Test CA");
        assert_eq!(info.expires, 1735689600000);
    }
}
