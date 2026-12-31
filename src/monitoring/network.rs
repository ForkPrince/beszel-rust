use crate::config::{get_env, proc_root, sys_root};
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

fn read_nic_counters() -> BTreeMap<String, NicCounters> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::networks()
            .into_iter()
            .map(|(name, (sent, recv, errors))| (name, NicCounters { sent, recv, errors }))
            .collect();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let content = fs::read_to_string(proc_root().join("net/dev")).unwrap_or_default();
        parse_proc_net_dev(&content)
    }
}

/// Jetson nvethernet sysfs byte counters are inflated; Go replaces
/// them with the MAC octet counters from ethtool stats.
#[cfg(target_os = "linux")]
fn is_nvidia_ethernet(name: &str) -> bool {
    if name.is_empty() || name.contains('/') {
        return false;
    }
    std::fs::read_link(format!("/sys/class/net/{name}/device/driver"))
        .map(|target| {
            target
                .file_name()
                .map(|n| n == "nvethernet")
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn is_nvidia_ethernet(_name: &str) -> bool {
    false
}

fn ethtool_counter(
    stats: &std::collections::HashMap<String, u64>,
    low_key: &str,
    high_key: &str,
) -> Option<u64> {
    let low = *stats.get(low_key)?;
    let Some(high) = stats.get(high_key) else {
        return Some(low);
    };
    // Low register accumulates past 32 bits; add, don't OR.
    if *high > (u64::MAX - low) >> 32 {
        return None;
    }
    Some((high << 32) + low)
}

#[cfg(target_os = "linux")]
fn correct_nvethernet_counters(name: &str, counters: &mut NicCounters) {
    let Some(stats) = ethtool_stats(name) else {
        return;
    };
    let (Some(tx), Some(rx)) = (
        ethtool_counter(&stats, "mmc_tx_octetcount_gb", "mmc_tx_octetcount_gb_h"),
        ethtool_counter(&stats, "mmc_rx_octetcount_gb", "mmc_rx_octetcount_gb_h"),
    ) else {
        return;
    };
    counters.sent = tx;
    counters.recv = rx;
}

#[cfg(not(target_os = "linux"))]
fn correct_nvethernet_counters(_name: &str, _counters: &mut NicCounters) {}

/// ETHTOOL_GDRVINFO/GSTRINGS/GSTATS via SIOCETHTOOL, like the Go
/// ethtool library. Returns stat name -> value.
#[cfg(target_os = "linux")]
fn ethtool_stats(name: &str) -> Option<std::collections::HashMap<String, u64>> {
    const SIOCETHTOOL: libc::Ioctl = 0x8946;
    #[repr(C)]
    struct Ifreq {
        name: [u8; 16],
        data: *mut u8,
        _pad: [u8; 16],
    }
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return None;
    }
    let ioctl = |buf: &mut [u8]| -> bool {
        let mut req = Ifreq {
            name: [0; 16],
            data: buf.as_mut_ptr(),
            _pad: [0; 16],
        };
        let bytes = name.as_bytes();
        if bytes.len() >= 16 {
            return false;
        }
        req.name[..bytes.len()].copy_from_slice(bytes);
        unsafe { libc::ioctl(fd, SIOCETHTOOL, &mut req) == 0 }
    };
    let result = (|| {
        // ethtool_drvinfo: n_stats at offset 180.
        let mut drvinfo = [0u8; 256];
        drvinfo[..4].copy_from_slice(&0x03u32.to_ne_bytes());
        if !ioctl(&mut drvinfo) {
            return None;
        }
        let n_stats = u32::from_ne_bytes(drvinfo[180..184].try_into().ok()?) as usize;
        if n_stats == 0 || n_stats > 8192 {
            return None;
        }
        // ethtool_gstrings {cmd, string_set=ETH_SS_STATS(1), len, data}
        let mut strings = vec![0u8; 12 + n_stats * 32];
        strings[..4].copy_from_slice(&0x1bu32.to_ne_bytes());
        strings[4..8].copy_from_slice(&1u32.to_ne_bytes());
        strings[8..12].copy_from_slice(&(n_stats as u32).to_ne_bytes());
        if !ioctl(&mut strings) {
            return None;
        }
        // ethtool_stats {cmd, n_stats, data[]}
        let mut values = vec![0u8; 8 + n_stats * 8];
        values[..4].copy_from_slice(&0x1du32.to_ne_bytes());
        values[4..8].copy_from_slice(&(n_stats as u32).to_ne_bytes());
        if !ioctl(&mut values) {
            return None;
        }
        let mut out = std::collections::HashMap::new();
        for i in 0..n_stats {
            let raw = &strings[12 + i * 32..12 + (i + 1) * 32];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(32);
            let key = String::from_utf8_lossy(&raw[..end]).into_owned();
            let value =
                u64::from_ne_bytes(values[8 + i * 8..16 + i * 8].try_into().ok()?);
            out.insert(key, value);
        }
        Some(out)
    })();
    unsafe { libc::close(fd) };
    result
}

#[derive(Clone, Debug, Default)]
pub struct NetworkResult {
    pub bandwidth: [u64; 2],
    pub interfaces: BTreeMap<String, [u64; 4]>,
    pub interface_errors: BTreeMap<String, [u64; 4]>,
    pub wifi_signals: BTreeMap<String, i8>,
    pub wifi: BTreeMap<String, WiFi>,
    /// AP interface names from the nl80211 inventory: `None` requests
    /// iwinfo discovery, `Some([])` means no APs and iwinfo is skipped.
    pub wifi_aps: Option<Vec<String>>,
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
    wifi_snapshot: Option<WifiSnapshot>,
    wifi_snapshot_at: Option<Instant>,
}

type WifiSnapshot = (
    BTreeMap<String, i8>,
    BTreeMap<String, WiFi>,
    Option<Vec<String>>,
);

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
            wifi_snapshot: None,
            wifi_snapshot_at: None,
        };
        c.initialize();
        c
    }

    fn initialize(&mut self) {
        self.valid.clear();
        let all = read_nic_counters();
        for (name, mut counters) in all {
            let use_mac = is_nvidia_ethernet(&name);
            if use_mac {
                correct_nvethernet_counters(&name, &mut counters);
            }
            if self.skip(&name, counters.recv, counters.sent) {
                continue;
            }
            self.valid.insert(name, use_mac);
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
        name == "lo"
            || name == "lo0"
            || name.to_ascii_lowercase().contains("loopback")
            || name.starts_with("lo") && cfg!(target_os = "linux")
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
        let all = read_nic_counters();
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
            let Some(cur) = all.get(&name).copied() else {
                continue;
            };
            let mut cur = cur;
            if use_mac {
                correct_nvethernet_counters(&name, &mut cur);
            }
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
        // Wi-Fi collection dumps the BSS cache on Linux and spawns a process
        // on macOS, so refresh on the default interval (or when the snapshot
        // is a minute old) and reuse it for real-time requests, like Go.
        let wifi_due = self.wifi_snapshot.is_none()
            || cache_time_ms == crate::DEFAULT_DATA_CACHE_TIME_MS
            || self
                .wifi_snapshot_at
                .map(|t| t.elapsed() >= std::time::Duration::from_secs(60))
                .unwrap_or(true);
        if wifi_due {
            self.wifi_snapshot = Some(if self.skip_wifi {
                (Default::default(), Default::default(), Some(Vec::new()))
            } else {
                let stale = self
                    .wifi_discovered_at
                    .map(|t| t.elapsed() >= std::time::Duration::from_secs(60))
                    .unwrap_or(true);
                if stale {
                    self.wifi_ifaces = discover_wifi_ifaces();
                    self.wifi_discovered_at = Some(Instant::now());
                }
                #[cfg(any(target_os = "windows", target_os = "macos"))]
                {
                    let wifi = crate::monitoring::platform::wifi();
                    let signals = wifi_signals(&wifi);
                    (signals, wifi, Some(Vec::new()))
                }
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                collect_wifi(&self.wifi_ifaces)
            });
            self.wifi_snapshot_at = Some(Instant::now());
        }
        let (wifi_signals, wifi, wifi_aps) = self.wifi_snapshot.clone().unwrap_or_default();
        result.wifi_signals = wifi_signals;
        result.wifi = wifi;
        result.wifi_aps = wifi_aps;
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
    if let Ok(entries) = fs::read_dir(sys_root().join("class/net")) {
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

fn wifi_signals(wifi: &BTreeMap<String, WiFi>) -> BTreeMap<String, i8> {
    wifi.iter()
        .filter_map(|(name, reading)| {
            reading
                .signal
                .map(|db| (name.clone(), db.round().max(-128.0) as i8))
        })
        .collect()
}

fn collect_wifi(ifaces: &[String]) -> WifiSnapshot {
    // Primary path is nl80211 directly, like the Go agent: it needs no
    // external binary, so it works in the Docker image (which has no `iw`)
    // and on minimal installs. Only an unusable nl80211 inventory falls
    // back to `iw` and /proc, so a disconnected station stays disconnected.
    #[cfg(target_os = "linux")]
    {
        let (readings, aps) = crate::monitoring::wifi_linux::collect();
        if let Some(wifi) = readings {
            let signals = wifi_signals(&wifi);
            return (signals, wifi, aps);
        }
    }
    let mut wifi = BTreeMap::new();
    for iface in ifaces {
        if let Ok(output) = std::process::Command::new("iw")
            .args(["dev", iface, "link"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(reading) = parse_iw_link(&text) {
                    wifi.insert(iface.clone(), reading);
                }
                // `iw` answered: connected or not, its word is final.
                continue;
            }
        }
        if let Ok(raw) = fs::read_to_string(proc_root().join("net/wireless")) {
            if let Some(signal) = parse_proc_net_wireless(&raw, iface) {
                wifi.insert(
                    iface.clone(),
                    WiFi {
                        signal: Some(signal),
                        ..Default::default()
                    },
                );
            }
        }
    }
    let signals = wifi_signals(&wifi);
    (signals, wifi, None)
}

fn parse_iw_link(text: &str) -> Option<WiFi> {
    if !text.contains("Connected to") {
        return None;
    }
    let mut reading = WiFi::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("SSID:") {
            reading.ssid = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("signal:") {
            if let Some(db) = v
                .split_whitespace()
                .next()
                .and_then(|num| num.parse::<f64>().ok())
            {
                if (-150.0..0.0).contains(&db) {
                    reading.signal = Some(db);
                }
            }
        }
    }
    Some(reading)
}

/// /proc/net/wireless columns after the interface name are
/// `status link level noise ...`: link is quality (0-70ish), level is the
/// RSSI in dBm. Reading link here was the old bug: a positive quality value
/// never passed the dBm range check, so the fallback never reported.
fn parse_proc_net_wireless(content: &str, iface: &str) -> Option<f64> {
    for line in content.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != iface {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let level = fields.get(2)?;
        let value = level.trim_end_matches('.').parse::<f64>().ok()?;
        if (-150.0..0.0).contains(&value) {
            return Some(value);
        }
        return None;
    }
    None
}

pub fn tcp_connections() -> [u32; 3] {
    if cfg!(not(target_os = "linux")) {
        return [0, 0, 0];
    }
    let net_dir = proc_root().join("net");
    let net_dir = net_dir.to_string_lossy();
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
    fn proc_net_wireless_level_not_link_quality() {
        let content = "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n wlan0: 0000   70.  -40.  -256        0      0      0      0      0        0\n wlan1: 0000    0.    0.  -256        0      0      0      0      0        0\n";
        assert_eq!(parse_proc_net_wireless(content, "wlan0"), Some(-40.0));
        assert_eq!(parse_proc_net_wireless(content, "wlan1"), None);
        assert_eq!(parse_proc_net_wireless(content, "wlan2"), None);
    }

    #[test]
    fn iw_link_parsing() {
        let connected = "Connected to 02:00:00:00:00:01 (on wlan0)\n\tSSID: Home Net\n\tfreq: 5180\n\tsignal: -52 dBm\n\tsignal avg: -54 dBm\n";
        let reading = parse_iw_link(connected).unwrap();
        assert_eq!(reading.ssid, "Home Net");
        assert_eq!(reading.signal, Some(-52.0));
        assert!(parse_iw_link("Not connected.\n").is_none());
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
    fn ethtool_mmc_counter_combining() {
        let mut stats = std::collections::HashMap::new();
        stats.insert("mmc_tx_octetcount_gb".to_string(), (1u64 << 32) + 5);
        stats.insert("mmc_tx_octetcount_gb_h".to_string(), 2);
        assert_eq!(
            ethtool_counter(&stats, "mmc_tx_octetcount_gb", "mmc_tx_octetcount_gb_h"),
            Some((2u64 << 32) + (1u64 << 32) + 5)
        );
        stats.remove("mmc_tx_octetcount_gb_h");
        assert_eq!(
            ethtool_counter(&stats, "mmc_tx_octetcount_gb", "mmc_tx_octetcount_gb_h"),
            Some((1u64 << 32) + 5)
        );
        assert_eq!(ethtool_counter(&stats, "missing", "missing_h"), None);
    }
}
