use crate::config::proc_root;
use crate::monitoring::cpu::{cgroup_v1_dir, cgroup_v2_dir};
use std::collections::HashMap;
use std::fs;

#[derive(Clone, Copy, Debug, Default)]
pub struct MemInfo {
    pub mem_total: u64,
    pub mem_free: u64,
    pub mem_available: u64,
    pub mem_available_present: bool,
    pub buffers: u64,
    pub cached: u64,
    pub sreclaimable: u64,
    pub shmem: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

impl MemInfo {
    /// gopsutil exposes Cached including SReclaimable, and Used as
    /// Total - Available (verified against the Go agent: the older
    /// total-free-buffers-cached formula under-reports by several
    /// percent on a busy host).
    pub fn gopsutil_cached(&self) -> u64 {
        self.cached.saturating_add(self.sreclaimable)
    }
    pub fn gopsutil_used(&self) -> u64 {
        // gopsutil: Used = Total - Available, where Available is
        // MemAvailable when the kernel reports it (even when it is 0
        // under extreme pressure), else Cached + Free.
        let available = if self.mem_available_present {
            self.mem_available
        } else {
            self.gopsutil_cached().saturating_add(self.mem_free)
        };
        self.mem_total.saturating_sub(available)
    }
}

pub fn read_meminfo() -> Option<MemInfo> {
    let content = fs::read_to_string(proc_root().join("meminfo")).ok()?;
    let mut info = MemInfo::default();
    let mut found = 0u8;
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if key == "MemAvailable" {
            info.mem_available_present = true;
        }
        let slot = match key {
            "MemTotal" => &mut info.mem_total,
            "MemFree" => &mut info.mem_free,
            "MemAvailable" => &mut info.mem_available,
            "Buffers" => &mut info.buffers,
            "Cached" => &mut info.cached,
            "SReclaimable" => &mut info.sreclaimable,
            "Shmem" => &mut info.shmem,
            "SwapTotal" => &mut info.swap_total,
            "SwapFree" => &mut info.swap_free,
            _ => continue,
        };
        if let Some(num) = rest.split_whitespace().next() {
            if let Ok(v) = num.parse::<u64>() {
                *slot = v.saturating_mul(1024);
                found += 1;
                if found == 9 {
                    break;
                }
            }
        }
    }
    Some(info)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryMetrics {
    pub total: u64,
    pub used: u64,
    pub buff_cache: u64,
}

pub fn calculate_host_memory_usage(v: &MemInfo, htop: bool) -> (u64, u64, u64) {
    let total = v.mem_total;
    let mut used = v.gopsutil_used();
    if used > total {
        used = total.saturating_sub(v.mem_available);
    }
    let cached = v.gopsutil_cached();
    let mut cache_buff = cached.min(total);
    cache_buff = cache_buff.saturating_add(v.buffers.min(total.saturating_sub(cache_buff)));
    cache_buff = cache_buff.saturating_sub(v.shmem.min(total));
    if cached == 0 && v.buffers == 0 {
        cache_buff = total.saturating_sub(v.mem_free).saturating_sub(used);
    }
    if htop {
        used = total.saturating_sub(v.mem_free).saturating_sub(cache_buff);
    }
    let swap_used = v.swap_total.saturating_sub(v.swap_free);
    (used, cache_buff, swap_used)
}

fn read_cgroup_stat(path: &str) -> Option<HashMap<String, u64>> {
    let raw = fs::read_to_string(path).ok()?;
    let mut map = HashMap::new();
    for line in raw.lines() {
        let mut f = line.split_whitespace();
        if let (Some(k), Some(v)) = (f.next(), f.next()) {
            if let Ok(v) = v.parse::<u64>() {
                map.insert(k.to_string(), v);
            }
        }
    }
    Some(map)
}

fn read_cgroup_memory_metrics(dir: &str, host_total: u64, v2: bool) -> Option<MemoryMetrics> {
    let (usage_file, limit_file, cache_key, shmem_key) = if v2 {
        ("memory.current", "memory.max", "file", "shmem")
    } else {
        (
            "memory.usage_in_bytes",
            "memory.limit_in_bytes",
            "total_cache",
            "total_shmem",
        )
    };
    let usage = fs::read_to_string(format!("{dir}/{usage_file}"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let raw_limit = fs::read_to_string(format!("{dir}/{limit_file}")).ok()?;
    let raw_limit = raw_limit.trim();
    let mut limit = 0u64;
    if !(v2 && raw_limit == "max") {
        limit = raw_limit.parse::<u64>().ok()?;
        if !v2 && (limit >= (1u64 << 63) - (1 << 20) || limit == 2_147_479_552) {
            limit = 0;
        } else if limit == 0 {
            return None;
        }
    }
    let mut total = limit;
    if host_total > 0 && (total == 0 || host_total < total) {
        total = host_total;
    }
    if total == 0 {
        return None;
    }
    let stat = read_cgroup_stat(&format!("{dir}/memory.stat"))?;
    let cache = *stat.get(cache_key)?;
    let shmem = *stat.get(shmem_key)?;
    let cache = cache.saturating_sub(shmem).min(usage);
    Some(MemoryMetrics {
        total,
        used: usage.saturating_sub(cache),
        buff_cache: cache,
    })
}

pub fn container_memory_metrics(force_use_cgroup: bool) -> Option<MemoryMetrics> {
    if !force_use_cgroup {
        return None;
    }
    let host_total = read_meminfo().map(|m| m.mem_total).unwrap_or(0);
    if let Some(dir) = cgroup_v2_dir() {
        if let Some(metrics) = read_cgroup_memory_metrics(&dir, host_total, true) {
            return Some(metrics);
        }
    }
    if let Some(dir) = cgroup_v1_dir("memory") {
        if let Some(metrics) = read_cgroup_memory_metrics(&dir, host_total, false) {
            return Some(metrics);
        }
    }
    None
}

/// Read ZFS ARC size in bytes from `/proc/spl/kstat/zfs/arcstats`.
pub fn zfs_arc_size() -> Option<u64> {
    let raw = fs::read_to_string(proc_root().join("spl/kstat/zfs/arcstats")).ok()?;
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[0] == "size" {
            if let Ok(v) = fields[2].parse::<u64>() {
                return Some(v);
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryStats {
    pub total: u64,
    pub used: u64,
    pub cache_buff: u64,
    pub arc: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub mem_pct: f64,
}

pub struct MemoryCollector {
    mem_calc_htop: bool,
    force_cgroup: bool,
    zfs: bool,
    swap_tracker: SwapTracker,
}

impl MemoryCollector {
    pub fn new(mem_calc: &str, force_cgroup: bool) -> Self {
        Self {
            mem_calc_htop: mem_calc == "htop",
            force_cgroup,
            zfs: zfs_arc_size().is_some(),
            swap_tracker: SwapTracker::default(),
        }
    }

    pub fn swap_io(&mut self, cache_time_ms: u16) -> Option<[u64; 2]> {
        if cfg!(not(target_os = "linux")) {
            let _ = cache_time_ms;
            return None;
        }
        self.swap_tracker.update(cache_time_ms, self.force_cgroup)
    }

    pub fn collect(&self) -> Option<MemoryStats> {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let (total, used, cache_buff, swap_total, swap_used) =
                crate::monitoring::platform::memory()?;
            return Some(MemoryStats {
                total,
                used,
                cache_buff,
                arc: 0,
                swap_total,
                swap_used,
                mem_pct: if total > 0 {
                    crate::config::round_two(used as f64 / total as f64 * 100.0)
                } else {
                    0.0
                },
            });
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
        let v = read_meminfo()?;
        let mut swap_total = v.swap_total;
        let mut swap_free = v.swap_free;
        let _ = &mut swap_total;
        let _ = &mut swap_free;
        let swap_used = v.swap_total.saturating_sub(v.swap_free);
        let mut arc = 0u64;
        let metrics = if let Some(m) = container_memory_metrics(self.force_cgroup) {
            m
        } else {
            let (used, cache_buff, _) = calculate_host_memory_usage(&v, self.mem_calc_htop);
            let mut m = MemoryMetrics {
                total: v.mem_total,
                used,
                buff_cache: cache_buff,
            };
            if self.zfs && !crate::monitoring::cpu::detect_lxc() {
                if let Some(size) = zfs_arc_size() {
                    if size > 0 && size < m.used {
                        arc = size;
                        m.used -= size;
                    }
                }
            }
            m
        };
        let mem_pct = if metrics.total > 0 {
            crate::config::round_two(metrics.used as f64 / metrics.total as f64 * 100.0)
        } else {
            0.0
        };
        Some(MemoryStats {
            total: metrics.total,
            used: metrics.used,
            cache_buff: metrics.buff_cache,
            arc,
            swap_total: v.swap_total,
            swap_used,
            mem_pct,
        })
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SwapSample {
    swap_in: Option<u64>,
    swap_out: Option<u64>,
    at: Option<std::time::Instant>,
}

fn parse_swap_sample(content: &str) -> SwapSample {
    let mut sample = SwapSample::default();
    for line in content.lines() {
        if sample.swap_in.is_some() && sample.swap_out.is_some() {
            break;
        }
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let slot = match key {
            "pswpin" => &mut sample.swap_in,
            "pswpout" => &mut sample.swap_out,
            _ => continue,
        };
        if let Ok(v) = value.parse::<u64>() {
            *slot = Some(v);
        }
    }
    sample
}

fn swap_rates(prev: SwapSample, cur: SwapSample, seconds: f64, page_size: f64) -> Option<[u64; 2]> {
    let delta =
        |cur: Option<u64>, prev: Option<u64>| -> Option<u64> { Some(cur?.saturating_sub(prev?)) };
    let swap_in = delta(cur.swap_in, prev.swap_in)?;
    let swap_out = delta(cur.swap_out, prev.swap_out)?;
    Some([
        (swap_in as f64 * page_size / seconds).round() as u64,
        (swap_out as f64 * page_size / seconds).round() as u64,
    ])
}

fn in_root_cgroup_v2() -> bool {
    let Some(dir) = cgroup_v2_dir() else {
        return false;
    };
    if !std::path::Path::new(&format!("{dir}/cgroup.controllers")).exists() {
        return false;
    }
    !std::path::Path::new(&format!("{dir}/cgroup.type")).exists()
}

pub struct SwapTracker {
    prev: HashMap<u16, SwapSample>,
    resolved: bool,
    scoped: bool,
    cgroup_dir: Option<String>,
}

impl Default for SwapTracker {
    fn default() -> Self {
        Self {
            prev: HashMap::new(),
            resolved: false,
            scoped: false,
            cgroup_dir: None,
        }
    }
}

impl SwapTracker {
    pub fn update(&mut self, cache_time_ms: u16, force_use_cgroup: bool) -> Option<[u64; 2]> {
        if !self.resolved {
            self.resolved = true;
            self.scoped =
                (force_use_cgroup || crate::monitoring::cpu::detect_lxc()) && !in_root_cgroup_v2();
            if self.scoped {
                self.cgroup_dir = cgroup_v2_dir();
            }
        }
        let path = if self.scoped {
            format!("{}/memory.stat", self.cgroup_dir.as_ref()?)
        } else {
            proc_root().join("vmstat").to_string_lossy().into_owned()
        };
        let content = fs::read_to_string(&path).unwrap_or_default();
        let mut cur = parse_swap_sample(&content);
        cur.at = Some(std::time::Instant::now());
        let prev = self.prev.insert(cache_time_ms, cur)?;
        let seconds = cur.at?.duration_since(prev.at?).as_secs_f64();
        if seconds <= 0.0 {
            return None;
        }
        #[cfg(unix)]
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        #[cfg(not(unix))]
        let page_size = 4096;
        let page_size = if page_size > 0 {
            page_size as f64
        } else {
            4096.0
        };
        swap_rates(prev, cur, seconds, page_size)
    }
}

#[cfg(test)]
mod swap_tests {
    use super::*;

    #[test]
    fn swap_sample_and_rates() {
        let prev = parse_swap_sample("nr_free_pages 1\npswpin 10\npswpout 20\npgmajfault 100\n");
        let cur = parse_swap_sample("nr_free_pages 1\npswpin 70\npswpout 20\npgmajfault 220\n");
        assert_eq!(swap_rates(prev, cur, 60.0, 4096.0), Some([4096, 0]));
        assert_eq!(swap_rates(cur, cur, 60.0, 4096.0), Some([0, 0]));
        let missing = parse_swap_sample("pswpin 1\npgmajfault 1\n");
        assert_eq!(swap_rates(missing, cur, 60.0, 4096.0), None);
        let reset = parse_swap_sample("pswpin 5\npswpout 5\n");
        assert_eq!(swap_rates(cur, reset, 60.0, 4096.0), Some([0, 0]));
    }
}
