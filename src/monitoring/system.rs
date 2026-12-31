use crate::config::{get_env, parse_duration};
use crate::wire::{Details, Info, Stats};
use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

pub const OS_LINUX: u8 = 0;

pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        if end > 0 {
            return String::from_utf8_lossy(&buf[..end]).to_string();
        }
    }
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn kernel_version() -> String {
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
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn arch() -> String {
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

pub fn os_pretty_name() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim().trim_matches('"').to_string();
            }
        }
    }
    String::new()
}

pub struct CpuInfoSummary {
    pub model: String,
    pub logical: i64,
    pub cores: i64,
    pub sockets: i64,
}

pub fn cpu_summary() -> CpuInfoSummary {
    let content = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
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
    let sockets = physical_ids.len() as i64;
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
        if let Ok(cpu) = fs::read_to_string("/sys/devices/system/cpu/cpu0/partname") {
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

pub fn cpu_model() -> String {
    cpu_summary().model
}

pub fn uptime() -> u64 {
    if let Ok(content) = fs::read_to_string("/proc/uptime") {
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

pub fn memory_total() -> u64 {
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
        os: OS_LINUX,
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
        os: OS_LINUX,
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
