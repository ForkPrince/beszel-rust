use crate::config::get_env;
use crate::monitoring::NameFilter;
use crate::wire::WiFi;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Default)]
struct NicCounters {
    sent: u64,
    recv: u64,
    errors: [u64; 4],
}

fn parse_proc_net_dev(content: &str) -> BTreeMap<String, NicCounters> {
    let mut out = BTreeMap::new();
    for line in content.lines().skip(2) {
        let Some((name, stats)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let fields: Vec<u64> = stats
            .split_whitespace()
            .map(|v| v.parse::<u64>().unwrap_or(0))
            .collect();
        let get = |i: usize| fields.get(i).copied().unwrap_or(0);
        out.insert(
            name.to_string(),
            NicCounters {
                sent: get(8),
                recv: get(0),
                errors: [get(10), get(2), get(11), get(3)],
            },
        );
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct NetworkResult {
    pub bandwidth: [u64; 2],
    pub interfaces: BTreeMap<String, [u64; 4]>,
    pub interface_errors: BTreeMap<String, [u64; 4]>,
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
    error_counters: HashMap<u16, HashMap<String, [u64; 4]>>,
    last_collect: HashMap<u16, Instant>,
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
            error_counters: HashMap::new(),
            last_collect: HashMap::new(),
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
        self.error_counters.clear();
        self.last_collect.clear();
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
        let now = Instant::now();
        let ms_elapsed = self
            .last_collect
            .insert(cache_time_ms, now)
            .map(|t| now.duration_since(t).as_millis() as u64)
            .unwrap_or(0);
        if self.baselines.get(&cache_time_ms).is_none() {
            self.baselines.insert(cache_time_ms, HashMap::new());
        }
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
        if total_sent > 10_000_000_000 || total_recv > 10_000_000_000 {
            log::warn!("Invalid net stats. Resetting. sent={total_sent} recv={total_recv}");
            self.initialize();
            for ni in result.interfaces.values_mut() {
                ni[0] = 0;
                ni[1] = 0;
            }
            total_sent = 0;
            total_recv = 0;
        }
        result.bandwidth = [total_sent, total_recv];
        result.interface_errors = self.error_counts(cache_time_ms, ms_elapsed, &all);
        let (wifi_signals, wifi) = if self.skip_wifi {
            (Default::default(), Default::default())
        } else {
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

    fn error_counts(
        &mut self,
        cache_time_ms: u16,
        ms_elapsed: u64,
        all: &BTreeMap<String, NicCounters>,
    ) -> BTreeMap<String, [u64; 4]> {
        let is_stale = cache_time_ms != 60_000 && ms_elapsed > 5 * cache_time_ms as u64;
        if is_stale {
            self.error_counters.remove(&cache_time_ms);
        }
        let previous = self.error_counters.entry(cache_time_ms).or_default();
        let mut out = BTreeMap::new();
        for name in self.valid.keys() {
            let Some(cur) = all.get(name) else {
                continue;
            };
            let mut counts = [0u64; 4];
            if let Some(prev) = previous.get(name) {
                for j in 0..4 {
                    counts[j] = if cur.errors[j] >= prev[j] {
                        cur.errors[j] - prev[j]
                    } else {
                        cur.errors[j]
                    };
                }
            }
            previous.insert(name.clone(), cur.errors);
            out.insert(name.clone(), counts);
        }
        out
    }
}

fn discover_wifi_ifaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let wireless =
                entry.path().join("wireless").exists() || entry.path().join("phy80211").exists();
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
                        wifi.insert(
                            iface,
                            WiFi {
                                ssid,
                                signal,
                                ap: false,
                            },
                        );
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
    for (iface, reading) in collect_iwinfo_aps() {
        if let Some(db) = reading.signal {
            signals.insert(iface.clone(), db.round().max(i8::MIN as f64) as i8);
        }
        wifi.insert(iface, reading);
    }
    (signals, wifi)
}

fn has_iwinfo() -> bool {
    static HAS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *HAS.get_or_init(|| {
        std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).any(|dir| dir.join("iwinfo").is_file()))
            .unwrap_or(false)
    })
}

fn collect_iwinfo_aps() -> BTreeMap<String, WiFi> {
    let mut out = BTreeMap::new();
    if !has_iwinfo() {
        return out;
    }
    let Ok(output) = std::process::Command::new("iwinfo").output() else {
        return out;
    };
    if output.stdout.is_empty() {
        return out;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for (name, block) in split_iwinfo_blocks(&text) {
        let Some(ssid) = parse_iwinfo_ap(&block) else {
            continue;
        };
        let mut signal = None;
        if let Ok(assoc) = std::process::Command::new("iwinfo")
            .args([&name, "assoclist"])
            .output()
        {
            if assoc.status.success() {
                signal = parse_assoc_rssi(&String::from_utf8_lossy(&assoc.stdout));
            }
        }
        out.insert(
            name,
            WiFi {
                ssid,
                signal,
                ap: true,
            },
        );
    }
    out
}

fn split_iwinfo_blocks(out: &str) -> Vec<(String, String)> {
    let mut starts: Vec<(usize, String)> = Vec::new();
    let mut offset = 0usize;
    for line in out.split_inclusive('\n') {
        let mut parts = line.splitn(2, |c: char| c == ' ' || c == '\t');
        if let (Some(name), Some(rest)) = (parts.next(), parts.next()) {
            if !name.is_empty() && rest.trim_start_matches([' ', '\t']).starts_with("ESSID:") {
                starts.push((offset, name.to_string()));
            }
        }
        offset += line.len();
    }
    let mut blocks = Vec::with_capacity(starts.len());
    for (i, (start, name)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map(|(s, _)| *s).unwrap_or(out.len());
        blocks.push((name.clone(), out[*start..end].to_string()));
    }
    blocks
}

fn parse_iwinfo_ap(block: &str) -> Option<String> {
    let master = block.lines().any(|line| {
        line.split_once("Mode:")
            .map(|(_, rest)| rest.trim_start_matches([' ', '\t']).starts_with("Master"))
            .unwrap_or(false)
    });
    if !master {
        return None;
    }
    let ssid = block
        .split_once("ESSID:")
        .and_then(|(_, rest)| {
            let rest = rest.trim_start();
            let rest = rest.strip_prefix('"')?;
            let end = rest.find('"')?;
            if end == 0 {
                None
            } else {
                Some(rest[..end].to_string())
            }
        })
        .unwrap_or_default();
    Some(ssid)
}

fn parse_assoc_rssi(out: &str) -> Option<f64> {
    let mut sum = 0i64;
    let mut count = 0i64;
    for line in out.lines() {
        let mut fields = line.split_whitespace();
        let Some(mac) = fields.next() else { continue };
        let mac_ok = mac.len() == 17
            && mac
                .split([':', '-'])
                .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()));
        if !mac_ok {
            continue;
        }
        let Some(rssi) = fields.next().and_then(|v| v.parse::<i64>().ok()) else {
            continue;
        };
        if fields.next() != Some("dBm") || rssi >= 0 || rssi < -150 {
            continue;
        }
        sum += rssi;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some((sum as f64 / count as f64).round())
    }
}

pub fn tcp_connections() -> [u32; 3] {
    let proc_dir = get_env("HOST_PROC")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/proc".to_string());
    let net_dir = format!("{proc_dir}/net");
    let sockstat = fs::read_to_string(format!("{net_dir}/sockstat")).unwrap_or_default();
    let sockstat6 = fs::read_to_string(format!("{net_dir}/sockstat6")).ok();
    let snmp = fs::read_to_string(format!("{net_dir}/snmp")).unwrap_or_default();
    parse_tcp_connections(&sockstat, sockstat6.as_deref(), &snmp).unwrap_or([0, 0, 0])
}

fn parse_tcp_connections(sockstat: &str, sockstat6: Option<&str>, snmp: &str) -> Option<[u32; 3]> {
    let inuse = proc_key_value(sockstat, "TCP:", "inuse")?;
    let tw = proc_key_value(sockstat, "TCP:", "tw")?;
    let inuse6 = sockstat6
        .and_then(|data| proc_key_value(data, "TCP6:", "inuse"))
        .unwrap_or(0);
    let established = snmp_value(snmp, "Tcp:", "CurrEstab")?;
    Some([established, tw, inuse.wrapping_add(inuse6).wrapping_add(tw)])
}

fn proc_line<'a>(data: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let mut rest = data;
    loop {
        let (line, after) = match rest.split_once('\n') {
            Some((line, after)) => (line, after),
            None => (rest, ""),
        };
        if let Some(stripped) = line.strip_prefix(prefix) {
            return Some((stripped, after));
        }
        if after.is_empty() {
            return None;
        }
        rest = after;
    }
}

fn proc_key_value(data: &str, prefix: &str, key: &str) -> Option<u32> {
    let (line, _) = proc_line(data, prefix)?;
    let mut fields = line.split_whitespace();
    loop {
        let name = fields.next()?;
        let value = fields.next().unwrap_or("");
        if name == key {
            return parse_u32(value);
        }
    }
}

fn snmp_value(data: &str, prefix: &str, key: &str) -> Option<u32> {
    let (header, after) = proc_line(data, prefix)?;
    let (values, _) = proc_line(after, prefix)?;
    let mut names = header.split_whitespace();
    let mut vals = values.split_whitespace();
    loop {
        let name = names.next()?;
        let value = vals.next().unwrap_or("");
        if name == key {
            return parse_u32(value);
        }
    }
}

fn parse_u32(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOCKSTAT: &str = "sockets: used 1146\nTCP: inuse 19 orphan 0 tw 4 alloc 49 mem 1586\nUDP: inuse 39 mem 1324\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n";
    const SOCKSTAT6: &str =
        "TCP6: inuse 20\nUDP6: inuse 37\nUDPLITE6: inuse 0\nRAW6: inuse 1\nFRAG6: inuse 0 memory 0\n";
    const SNMP: &str = "Ip: Forwarding DefaultTTL InReceives\nIp: 1 64 35453870\nTcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\nTcp: 1 200 120000 -1 662852 166609 251669 9226 22 38517077 33635642 125762 583 636264 0\nUdp: InDatagrams NoPorts\nUdp: 1718187 187997\n";

    #[test]
    fn tcp_connections_from_fixtures() {
        assert_eq!(
            parse_tcp_connections(SOCKSTAT, Some(SOCKSTAT6), SNMP),
            Some([22, 4, 43])
        );
        assert_eq!(
            parse_tcp_connections(SOCKSTAT, None, SNMP),
            Some([22, 4, 23])
        );
        assert_eq!(parse_tcp_connections("", Some(SOCKSTAT6), SNMP), None);
        assert_eq!(parse_tcp_connections(SOCKSTAT, Some(SOCKSTAT6), ""), None);
        assert_eq!(
            parse_tcp_connections("sockets: used 5\nUDP: inuse 1 mem 0\n", None, SNMP),
            None
        );
    }

    #[test]
    fn proc_net_dev_error_fields() {
        let content = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 1000 10 3 4 0 0 0 0 2000 20 5 6 0 0 0 0\n";
        let parsed = parse_proc_net_dev(content);
        let eth0 = parsed["eth0"];
        assert_eq!(eth0.recv, 1000);
        assert_eq!(eth0.sent, 2000);
        assert_eq!(eth0.errors, [5, 3, 6, 4]);
    }

    #[test]
    fn iwinfo_ap_parsing() {
        let out = "wlan0     ESSID: \"HomeNet\"\n          Access Point: AA:BB:CC:DD:EE:FF\n          Mode: Master  Channel: 6\nwlan1     ESSID: \"Other\"\n          Mode: Client  Channel: 1\n";
        let blocks = split_iwinfo_blocks(out);
        assert_eq!(blocks.len(), 2);
        assert_eq!(parse_iwinfo_ap(&blocks[0].1).as_deref(), Some("HomeNet"));
        assert_eq!(parse_iwinfo_ap(&blocks[1].1), None);
        let assoc = "AA:BB:CC:DD:EE:01  -60  dBm  (SNR 40)  1000 ms ago\nAA:BB:CC:DD:EE:02  -70  dBm  (SNR 30)  2000 ms ago\nnot a client line\n";
        assert_eq!(parse_assoc_rssi(assoc), Some(-65.0));
        assert_eq!(parse_assoc_rssi(""), None);
    }
}
