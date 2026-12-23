use crate::monitoring::cpu::{cgroup_v1_dir, cgroup_v2_dir};
use std::collections::HashMap;
use std::fs;

#[derive(Clone, Copy, Debug, Default)]
pub struct MemInfo {
    pub mem_total: u64,
    pub mem_free: u64,
    pub mem_available: u64,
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
        if self.mem_available > 0 {
            self.mem_total.saturating_sub(self.mem_available)
        } else {
            self.mem_total
                .saturating_sub(self.mem_free)
                .saturating_sub(self.buffers)
                .saturating_sub(self.gopsutil_cached())
        }
    }
}

pub fn read_meminfo() -> Option<MemInfo> {
    let content = fs::read_to_string("/proc/meminfo").ok()?;
    let mut info = MemInfo::default();
    let mut found = 0u8;
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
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
    if v.cached == 0 && v.buffers == 0 {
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
        ("memory.usage_in_bytes", "memory.limit_in_bytes", "total_cache", "total_shmem")
    };
    let usage = fs::read_to_string(format!("{dir}/{usage_file}")).ok()?.trim().parse::<u64>().ok()?;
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
    let raw = fs::read_to_string("/proc/spl/kstat/zfs/arcstats").ok()?;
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
}

impl MemoryCollector {
    pub fn new(mem_calc: &str, force_cgroup: bool) -> Self {
        Self {
            mem_calc_htop: mem_calc == "htop",
            force_cgroup,
            zfs: zfs_arc_size().is_some(),
        }
    }

    pub fn collect(&self) -> Option<MemoryStats> {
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
            let (used, cache_buff, _) =
                calculate_host_memory_usage(&v, self.mem_calc_htop);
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
