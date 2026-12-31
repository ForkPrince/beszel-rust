use crate::config::{etc_root, get_env, parse_duration, proc_root, sys_root};
use crate::wire::{Details, Info, Stats, WiFi};
use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

pub const OS_LINUX: u8 = 0;
pub const OS_DARWIN: u8 = 1;
pub const OS_WINDOWS: u8 = 2;

pub fn os_id() -> u8 {
    if cfg!(target_os = "macos") {
        OS_DARWIN
    } else if cfg!(target_os = "windows") {
        OS_WINDOWS
    } else {
        OS_LINUX
    }
}

pub fn hostname() -> String {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let name = crate::monitoring::platform::hostname();
        if !name.is_empty() {
            return name;
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        if end > 0 {
            return String::from_utf8_lossy(&buf[..end]).to_string();
        }
    }
    fs::read_to_string(etc_root().join("hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
    }
    #[cfg(target_os = "windows")]
    String::new()
}

pub fn kernel_version() -> String {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::kernel_version();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } == 0 {
        let bytes: Vec<u8> = uts
            .release
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8)
            .collect();
        return String::from_utf8_lossy(&bytes).to_string();
    }
    fs::read_to_string(proc_root().join("sys/kernel/osrelease"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
    }
}

pub fn arch() -> String {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::arch();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } == 0 {
        let bytes: Vec<u8> = uts
            .machine
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8)
            .collect();
        return String::from_utf8_lossy(&bytes).to_string();
    }
    std::env::consts::ARCH.to_string()
    }
}

pub fn os_pretty_name() -> String {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::os_name();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    if let Ok(content) = fs::read_to_string(etc_root().join("os-release")) {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim().trim_matches('"').to_string();
            }
        }
    }
    String::new()
    }
}

pub struct CpuInfoSummary {
    pub model: String,
    pub logical: i64,
    pub cores: i64,
    pub sockets: i64,
}

pub fn cpu_summary() -> CpuInfoSummary {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let (cores, logical) = crate::monitoring::platform::cpu_counts();
        return CpuInfoSummary {
            model: crate::monitoring::platform::cpu_brand(),
            logical,
            cores,
            sockets: if cfg!(target_os = "windows") { 1 } else { 0 },
        };
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    let content = fs::read_to_string(proc_root().join("cpuinfo")).unwrap_or_default();
    let mut model = String::new();
    let mut logical = 0i64;
    let mut cores_per_socket = 0i64;
    let mut physical_ids = std::collections::BTreeSet::new();
    let mut core_keys = std::collections::BTreeSet::new();
    let mut cur_phys: Option<String> = None;
    let mut cur_core: Option<String> = None;

    let mut flush = |phys: &Option<String>, core: &Option<String>| {
        if let (Some(p), Some(c)) = (phys, core) {
            core_keys.insert(format!("{p}:{c}"));
        }
    };

    for line in content.lines() {
        let Some((key, value)) = line.split_once(':') else {
            if line.trim().is_empty() {
                flush(&cur_phys, &cur_core);
                cur_phys = None;
                cur_core = None;
            }
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "processor" => logical += 1,
            "model name" | "cpu model" | "Processor" if model.is_empty() => {
                model = value.to_string();
            }
            "physical id" => {
                physical_ids.insert(value.to_string());
                cur_phys = Some(value.to_string());
            }
            "core id" => cur_core = Some(value.to_string()),
            "cpu cores" => {
                if let Ok(v) = value.parse::<i64>() {
                    cores_per_socket = cores_per_socket.max(v);
                }
            }
            _ => {}
        }
    }
    flush(&cur_phys, &cur_core);

    if logical == 0 {
        if let Ok(c) = std::thread::available_parallelism() {
            logical = c.get() as i64;
        }
    }
    // PhysicalID is only a socket id on x86 Linux; Go reports 0 else.
    let sockets = if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
        physical_ids.len() as i64
    } else {
        0
    };
    let mut cores = if !core_keys.is_empty() {
        core_keys.len() as i64
    } else if cores_per_socket > 0 && sockets > 0 {
        cores_per_socket * sockets
    } else {
        (logical + 1) / 2
    };
    if cores <= 0 {
        cores = logical;
    }
    if cores > logical && logical > 0 {
        cores = logical;
    }
    if model.is_empty() {
        // MIPS and embedded fallbacks used by the Go agent.
        let mut parts = Vec::new();
        for key in ["cpu model", "system type"] {
            for line in content.lines() {
                if let Some(rest) = line.trim_start().strip_prefix(key) {
                    let rest = rest.trim_start();
                    if let Some(rest) = rest.strip_prefix(':') {
                        let value = rest.trim();
                        if !value.is_empty() {
                            parts.push(value.to_string());
                            break;
                        }
                    }
                }
            }
        }
        model = parts.join(" / ");
    }
    if model.is_empty() {
        if let Ok(cpu) = fs::read_to_string(sys_root().join("devices/system/cpu/cpu0/partname")) {
            model = cpu.trim().to_string();
        }
    }
    CpuInfoSummary {
        model,
        logical,
        cores,
        sockets,
    }
    }
}

pub fn cpu_model() -> String {
    cpu_summary().model
}

pub fn uptime() -> u64 {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::uptime();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    if let Ok(content) = fs::read_to_string(proc_root().join("uptime")) {
        if let Some(first) = content.split_whitespace().next() {
            if let Ok(secs) = first.parse::<f64>() {
                if secs.is_finite() && secs >= 0.0 {
                    return secs as u64;
                }
            }
        }
    }
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    if unsafe { libc::sysinfo(&mut info) } == 0 {
        return info.uptime.max(0) as u64;
    }
    0
    }
}

pub fn memory_total() -> u64 {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::memory_total();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    crate::monitoring::memory::read_meminfo()
        .map(|m| m.mem_total)
        .unwrap_or(0)
}

/// Static host details. Mirrors `refreshSystemDetails` in the Go agent.
pub fn collect_details(force_use_cgroup: bool) -> Details {
    let cpu = cpu_summary();
    let mut threads = cpu.logical;
    let mut cores = cpu.cores;
    if let Some(count) = crate::monitoring::cpu::container_cpu_count(force_use_cgroup) {
        if count > 0 {
            threads = count as i64;
        }
    }
    if threads > 0 && threads < cores {
        cores = threads;
    }
    let mut mem_total = memory_total();
    if let Some(metrics) = crate::monitoring::memory::container_memory_metrics(force_use_cgroup) {
        if metrics.total > 0 {
            mem_total = metrics.total;
        }
    } else if mem_total == 0 {
        mem_total = memory_total();
    }
    let smart_interval = get_env("SMART_INTERVAL")
        .and_then(|v| parse_duration(&v))
        .filter(|d| !d.is_zero())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    let zfs_interval = get_env("ZFS_INTERVAL")
        .and_then(|v| parse_duration(&v))
        .filter(|d| !d.is_zero())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    Details {
        hostname: hostname(),
        kernel: kernel_version(),
        cores,
        threads,
        cpu_model: cpu.model,
        os: os_id(),
        os_name: os_pretty_name(),
        arch: arch(),
        podman: false,
        memory_total: mem_total,
        smart_interval_ns: smart_interval,
        zfs_interval_ns: zfs_interval,
        sockets: cpu.sockets,
    }
}

pub fn base_info(agent_version: &str) -> Info {
    let cpu = cpu_summary();
    Info {
        hostname: hostname(),
        kernel_version: kernel_version(),
        cores: cpu.cores,
        threads: cpu.logical,
        cpu_model: cpu.model,
        agent_version: agent_version.to_string(),
        os: os_id(),
        root_disk_name: String::new(),
        ..Default::default()
    }
}

/// Update the dynamic Info fields from collected Stats and Details.
pub fn update_info_from_stats(
    info: &mut Info,
    stats: &Stats,
    details: &Details,
    dashboard_temp: f64,
) {
    info.cpu = stats.cpu;
    info.mem_pct = stats.mem_pct;
    info.disk_pct = stats.disk_pct;
    info.inodes_pct = if stats.inodes_total > 0.0 {
        crate::config::round_two(stats.inodes_used / stats.inodes_total * 100.0)
    } else {
        0.0
    };
    info.load_avg = stats.load_avg;
    info.battery = stats.battery;
    info.uptime = uptime();
    info.bandwidth_bytes = stats.bandwidth[0].saturating_add(stats.bandwidth[1]);
    info.threads = details.threads;
    info.gpu_pct = stats
        .gpu_data
        .values()
        .map(|g| g.usage)
        .fold(0.0_f64, f64::max);
    info.dashboard_temp = dashboard_temp;
    info.extra_fs_pct = stats
        .extra_fs
        .iter()
        .filter(|(_, fs)| fs.disk_total > 0.0)
        .map(|(k, fs)| {
            (
                k.clone(),
                crate::config::round_two(fs.disk_used / fs.disk_total * 100.0),
            )
        })
        .collect::<BTreeMap<_, _>>();
}

pub fn uptime_duration() -> Duration {
    Duration::from_secs(uptime())
}

fn has_iwinfo() -> bool {
    static HAS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *HAS.get_or_init(|| {
        std::env::var_os("PATH")
            .map(|paths| {
                std::env::split_paths(&paths).any(|dir| {
                    let path = dir.join("iwinfo");
                    path.is_file()
                })
            })
            .unwrap_or(false)
    })
}

fn run_iwinfo(args: &[&str]) -> Option<String> {
    let mut child = std::process::Command::new("iwinfo")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let buf = reader.join().ok()?;
    if buf.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).to_string())
}

fn split_iwinfo_blocks(out: &str) -> Vec<(String, String)> {
    let mut starts: Vec<(usize, String)> = Vec::new();
    let mut offset = 0usize;
    for line in out.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(name), Some(second)) = (fields.next(), fields.next()) {
            if second.starts_with("ESSID:") && !line.starts_with(char::is_whitespace) {
                starts.push((offset, name.to_string()));
            }
        }
        offset += line.len() + 1;
    }
    let mut blocks = Vec::new();
    for (i, (start, name)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map(|(s, _)| *s).unwrap_or(out.len());
        blocks.push((name.clone(), out[*start..end].to_string()));
    }
    blocks
}

fn parse_iwinfo_info(block: &str) -> Option<String> {
    let mut is_ap = false;
    let mut ssid = String::new();
    for line in block.lines() {
        if let Some(rest) = line.split("Mode:").nth(1) {
            if rest.trim_start().starts_with("Master") {
                is_ap = true;
            }
        }
        if let Some(rest) = line.split("ESSID:").nth(1) {
            let rest = rest.trim();
            if let Some(quoted) = rest.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    ssid = quoted[..end].to_string();
                }
            }
        }
    }
    if is_ap {
        Some(ssid)
    } else {
        None
    }
}

fn parse_assoc_rssi(out: &str) -> Option<f64> {
    let mut sum = 0i64;
    let mut count = 0i64;
    for line in out.lines() {
        let mut fields = line.split_whitespace();
        let Some(mac) = fields.next() else { continue };
        let mac_parts: Vec<&str> = mac.split([':', '-']).collect();
        if mac_parts.len() != 6
            || !mac_parts
                .iter()
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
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
        return None;
    }
    Some((sum as f64 / count as f64).round())
}

/// OpenWrt AP readings via iwinfo. `aps` is the nl80211 AP inventory:
/// `Some([])` skips iwinfo entirely, `Some(names)` queries only those
/// interfaces, and `None` (unusable inventory) falls back to discovery.
pub fn collect_wifi_aps(aps: Option<&[String]>) -> BTreeMap<String, WiFi> {
    let mut results = BTreeMap::new();
    if cfg!(not(target_os = "linux")) {
        return results;
    }
    if get_env("SKIP_WIFI").map(|v| v == "true").unwrap_or(false) || !has_iwinfo() {
        return results;
    }
    if let Some(names) = aps {
        if names.is_empty() {
            return results;
        }
        for name in names {
            let Some(out) = run_iwinfo(&[name, "info"]) else {
                continue;
            };
            let Some(ssid) = parse_iwinfo_info(&out) else {
                continue;
            };
            let signal =
                run_iwinfo(&[name, "assoclist"]).and_then(|assoc| parse_assoc_rssi(&assoc));
            results.insert(
                name.clone(),
                WiFi {
                    ssid,
                    signal,
                    ap: true,
                    profile: String::new(),
                },
            );
        }
        return results;
    }
    let Some(out) = run_iwinfo(&[]) else {
        return results;
    };
    for (name, block) in split_iwinfo_blocks(&out) {
        let Some(ssid) = parse_iwinfo_info(&block) else {
            continue;
        };
        let signal = run_iwinfo(&[&name, "assoclist"]).and_then(|assoc| parse_assoc_rssi(&assoc));
        results.insert(
            name,
            WiFi {
                ssid,
                signal,
                ap: true,
                profile: String::new(),
            },
        );
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iwinfo_ap_parsing() {
        let out = "wlan0     ESSID: \"HomeNet\"\n          Mode: Master  Channel: 6\nwlan1     ESSID: \"Other\"\n          Mode: Client  Channel: 6\n";
        let blocks = split_iwinfo_blocks(out);
        assert_eq!(blocks.len(), 2);
        assert_eq!(parse_iwinfo_info(&blocks[0].1).unwrap(), "HomeNet");
        assert!(parse_iwinfo_info(&blocks[1].1).is_none());
    }

    #[test]
    fn assoc_rssi_average() {
        let out = "AA:BB:CC:DD:EE:FF  -50  dBm  -95 dBm (SNR 45)  120 ms ago\n11:22:33:44:55:66  -61  dBm  -95 dBm (SNR 34)  80 ms ago\nnot-a-mac  -40  dBm\n";
        assert_eq!(parse_assoc_rssi(out), Some(-56.0));
        assert_eq!(parse_assoc_rssi("No station connected\n"), None);
        assert_eq!(parse_assoc_rssi("AA:BB:CC:DD:EE:FF  0  dBm\n"), None);
    }
}
