use crate::config::get_env;
use crate::monitoring::NameFilter;
use crate::wire::WiFi;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::time::Instant;

#[derive(Clone, Debug, Default)]
struct NicCounters {
    sent: u64,
    recv: u64,
}

fn parse_proc_net_dev(content: &str) -> BTreeMap<String, NicCounters> {
    let mut out = BTreeMap::new();
    for line in content.lines().skip(2) {
        let Some((name, stats)) = line.split_once(':') else { continue };
        let name = name.trim();
        let mut fields = stats.split_whitespace();
        let recv = fields.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let sent = fields
            .nth(7)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        out.insert(name.to_string(), NicCounters { sent, recv });
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct NetworkResult {
    pub bandwidth: [u64; 2],
    pub interfaces: BTreeMap<String, [u64; 4]>,
    pub wifi_signals: BTreeMap<String, i8>,
    pub wifi: BTreeMap<String, WiFi>,
}

#[derive(Default)]
struct NicBaseline {
    sent: u64,
    recv: u64,
    at: Option<Instant>,
}

pub struct NetworkCollector {
    valid: BTreeMap<String, bool>,
    nics: Option<NameFilter>,
    baselines: HashMap<u16, HashMap<String, NicBaseline>>,
    skip_wifi: bool,
    wifi_ifaces: Vec<String>,
    wifi_discovered_at: Option<Instant>,
}

impl NetworkCollector {
    pub fn new() -> Self {
        let nics = get_env("NICS").map(|v| NameFilter::parse_nic(&v));
        let mut c = Self {
            valid: BTreeMap::new(),
            nics,
            baselines: HashMap::new(),
            skip_wifi: get_env("SKIP_WIFI").map(|v| v == "true").unwrap_or(false),
            wifi_ifaces: Vec::new(),
            wifi_discovered_at: None,
        };
        c.initialize();
        c
    }

    fn initialize(&mut self) {
        self.valid.clear();
        let content = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let all = parse_proc_net_dev(&content);
        for (name, counters) in all {
            if self.skip(&name, counters.recv, counters.sent) {
                continue;
            }
            self.valid.insert(name, false);
        }
        self.baselines.clear();
    }

    fn skip(&self, name: &str, recv: u64, sent: u64) -> bool {
        if let Some(filter) = &self.nics {
            if !filter.allows(name) {
                return true;
            }
            // Whitelist mode honors explicit inclusion without auto-filtering.
            if !filter.is_blacklist_mode() {
                return false;
            }
        }
        name.starts_with("lo")
            || name.starts_with("docker")
            || name.starts_with("br-")
            || name.starts_with("veth")
            || name.starts_with("bond")
            || name.starts_with("cali")
            || recv == 0
            || sent == 0
    }

    fn ensure_initialized(&mut self) {
        if self.valid.is_empty() {
            self.initialize();
        }
    }

    pub fn collect(&mut self, cache_time_ms: u16) -> NetworkResult {
        self.ensure_initialized();
        let mut result = NetworkResult::default();
        let content = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let all = parse_proc_net_dev(&content);
        if self.baselines.get(&cache_time_ms).is_none() {
            self.baselines.insert(cache_time_ms, HashMap::new());
        }
        let now = Instant::now();
        let mut total_sent = 0u64;
        let mut total_recv = 0u64;
        let map = self.baselines.get_mut(&cache_time_ms).unwrap();
        for (name, use_mac) in self.valid.clone() {
            let _ = use_mac;
            let Some(cur) = all.get(&name) else {
                continue;
            };
            let entry = map.entry(name.clone()).or_default();
            let elapsed_ms = entry
                .at
                .map(|t| now.duration_since(t).as_millis() as u64)
                .unwrap_or(0);
            let prev_sent = entry.sent;
            let prev_recv = entry.recv;
            let had_prev = entry.at.is_some();
            let up_delta = if had_prev {
                if cur.sent >= prev_sent {
                    cur.sent - prev_sent
                } else {
                    cur.sent
                }
            } else {
                0
            };
            let down_delta = if had_prev {
                if cur.recv >= prev_recv {
                    cur.recv - prev_recv
                } else {
                    cur.recv
                }
            } else {
                0
            };
            let up_rate = if had_prev && elapsed_ms > 0 {
                up_delta.saturating_mul(1000) / elapsed_ms
            } else {
                0
            };
            let down_rate = if had_prev && elapsed_ms > 0 {
                down_delta.saturating_mul(1000) / elapsed_ms
            } else {
                0
            };
            entry.sent = cur.sent;
            entry.recv = cur.recv;
            entry.at = Some(now);
            result
                .interfaces
                .insert(name, [up_rate, down_rate, cur.sent, cur.recv]);
            total_sent = total_sent.saturating_add(up_rate);
            total_recv = total_recv.saturating_add(down_rate);
        }
        // 5 GB/s anomaly guard resets tracking.
        if total_sent > 10_000_000_000 || total_recv > 10_000_000_000 {
            self.initialize();
            return NetworkResult::default();
        }
        result.bandwidth = [total_sent, total_recv];
        let (wifi_signals, wifi) = if self.skip_wifi {
            (Default::default(), Default::default())
        } else {
            // Wireless interface discovery is cached; signal reads are not.
            let stale = self
                .wifi_discovered_at
                .map(|t| t.elapsed() >= std::time::Duration::from_secs(60))
                .unwrap_or(true);
            if stale {
                self.wifi_ifaces = discover_wifi_ifaces();
                self.wifi_discovered_at = Some(Instant::now());
            }
            collect_wifi(&self.wifi_ifaces)
        };
        result.wifi_signals = wifi_signals;
        result.wifi = wifi;
        result
    }
}

fn discover_wifi_ifaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let wireless = entry.path().join("wireless").exists()
                || entry.path().join("phy80211").exists();
            if wireless {
                ifaces.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    ifaces
}

fn collect_wifi(ifaces: &[String]) -> (BTreeMap<String, i8>, BTreeMap<String, WiFi>) {
    let mut signals = BTreeMap::new();
    let mut wifi = BTreeMap::new();
    // Prefer `iw` if available: it gives association state, SSID, and dBm.
    {
        for iface in ifaces {
            let iface = iface.clone();
            if let Ok(output) = std::process::Command::new("iw")
                .args(["dev", &iface, "link"])
                .output()
            {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    if text.contains("Connected") {
                        let mut ssid = String::new();
                        let mut signal = None;
                        for line in text.lines() {
                            let line = line.trim();
                            if let Some(v) = line.strip_prefix("SSID:") {
                                ssid = v.trim().to_string();
                            } else if let Some(v) = line.strip_prefix("signal:") {
                                if let Some(num) = v.split_whitespace().next() {
                                    if let Ok(db) = num.parse::<f64>() {
                                        if (-150.0..0.0).contains(&db) {
                                            signal = Some(db);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(db) = signal {
                            signals.insert(iface.clone(), db.round() as i8);
                        }
                        wifi.insert(iface, WiFi { ssid, signal });
                        continue;
                    }
                }
            }
            // Fallback to /proc/net/wireless RSSI (dBm).
            if let Ok(raw) = fs::read_to_string("/proc/net/wireless") {
                for line in raw.lines().skip(2) {
                    if let Some((name, rest)) = line.split_once(':') {
                        if name.trim() == iface {
                            let fields: Vec<&str> = rest.split_whitespace().collect();
                            if let Some(level) = fields.get(1) {
                                if let Ok(v) = level.trim_end_matches('.').parse::<f64>() {
                                    if (-150.0..0.0).contains(&v) {
                                        signals.insert(iface.clone(), v.round() as i8);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (signals, wifi)
}
