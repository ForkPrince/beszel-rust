use crate::config::proc_root;
use std::collections::HashMap;
use std::fs;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Default)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    pub guest: u64,
    pub guest_nice: u64,
}

impl CpuTimes {
    pub fn all_and_busy(&self) -> (f64, f64) {
        // Linux excludes guest/guest_nice from total to match kernel accounting.
        let tot = self.user
            + self.system
            + self.idle
            + self.nice
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal;
        let busy = tot.saturating_sub(self.idle + self.iowait);
        (tot as f64, busy as f64)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CpuMetrics {
    pub total: f64,
    pub user: f64,
    pub system: f64,
    pub iowait: f64,
    pub steal: f64,
    pub idle: f64,
    pub irq: f64,
    pub softirq: f64,
    pub nice: f64,
    pub from_cgroup: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CpuCollector {
    last_total: HashMap<u16, CpuTimes>,
    last_cores: HashMap<u16, Vec<CpuTimes>>,
    cgroup_samples: HashMap<u16, CgroupCpuSample>,
    force_cgroup: bool,
    // detect_lxc() reads /proc/self/mountinfo; the answer cannot change
    // during the process lifetime, so probe once instead of per collect.
    is_lxc: bool,
}

#[derive(Clone, Copy, Debug)]
struct CgroupCpuSample {
    usage_usec: u64,
    user_usec: u64,
    system_usec: u64,
    cores: f64,
    at: Instant,
}

fn clamp_percent(v: f64) -> f64 {
    v.clamp(0.0, 100.0)
}

pub fn parse_proc_stat(content: &str) -> (CpuTimes, Vec<CpuTimes>) {
    let mut total = CpuTimes::default();
    let mut cores = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        if !name.starts_with("cpu") {
            continue;
        }
        let is_total = name == "cpu";
        if !is_total && !name[3..].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let mut vals = [0u64; 10];
        let mut n = 0;
        for part in parts {
            if n >= vals.len() {
                break;
            }
            if let Ok(v) = part.parse::<u64>() {
                vals[n] = v;
                n += 1;
            }
        }
        if n < 4 {
            continue;
        }
        let t = CpuTimes {
            user: vals[0],
            nice: vals[1],
            system: vals[2],
            idle: vals[3],
            iowait: vals[4],
            irq: vals[5],
            softirq: vals[6],
            steal: vals[7],
            guest: vals[8],
            guest_nice: vals[9],
        };
        if is_total {
            total = t;
        } else {
            cores.push(t);
        }
    }
    (total, cores)
}

fn calculate_busy(t1: CpuTimes, t2: CpuTimes) -> f64 {
    let (a1, b1) = t1.all_and_busy();
    let (a2, b2) = t2.all_and_busy();
    if a2 <= a1 || b2 <= b1 {
        return 0.0;
    }
    clamp_percent((b2 - b1) / (a2 - a1) * 100.0)
}

fn metrics_from_times(t1: CpuTimes, t2: CpuTimes) -> CpuMetrics {
    let (a1, _) = t1.all_and_busy();
    let (a2, _) = t2.all_and_busy();
    let total_delta = a2 - a1;
    if total_delta <= 0.0 {
        return CpuMetrics::default();
    }
    let pct = |cur: u64, prev: u64| {
        let delta = cur.saturating_sub(prev) as f64;
        clamp_percent(delta / total_delta * 100.0)
    };
    CpuMetrics {
        total: calculate_busy(t1, t2),
        user: pct(t2.user, t1.user),
        system: pct(t2.system, t1.system),
        iowait: pct(t2.iowait, t1.iowait),
        steal: pct(t2.steal, t1.steal),
        idle: pct(t2.idle, t1.idle),
        irq: pct(t2.irq, t1.irq),
        softirq: pct(t2.softirq, t1.softirq),
        nice: pct(t2.nice, t1.nice),
        from_cgroup: false,
    }
}

pub fn detect_lxc() -> bool {
    if let Ok(data) = fs::read_to_string("/proc/self/mountinfo") {
        for line in data.lines() {
            if let Some((left, right)) = line.split_once(" - ") {
                let fields: Vec<&str> = left.split_whitespace().collect();
                let post: Vec<&str> = right.split_whitespace().collect();
                if fields.len() >= 5
                    && !post.is_empty()
                    && fields[4] == "/proc/stat"
                    && post[0] == "fuse.lxcfs"
                {
                    return true;
                }
            }
        }
    }
    if std::env::var("container").ok().as_deref() == Some("lxc") {
        return true;
    }
    if let Ok(data) = fs::read_to_string("/run/systemd/container") {
        if data.trim() == "lxc" {
            return true;
        }
    }
    false
}

pub(crate) fn cgroup_v2_dir() -> Option<String> {
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    if !content.lines().any(|l| l.starts_with("0::")) {
        return None;
    }
    // Walk mountinfo for the cgroup2 mount; fall back to /sys/fs/cgroup.
    if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
        for line in mi.lines() {
            if let Some((left, right)) = line.split_once(" - ") {
                let lf: Vec<&str> = left.split_whitespace().collect();
                let rf: Vec<&str> = right.split_whitespace().collect();
                if lf.len() >= 5 && rf.first().copied() == Some("cgroup2") {
                    return Some(lf[4].to_string());
                }
            }
        }
    }
    Some("/sys/fs/cgroup".to_string())
}

pub(crate) fn cgroup_v1_dir(controller: &str) -> Option<String> {
    let mi = fs::read_to_string("/proc/self/mountinfo").ok()?;
    for line in mi.lines() {
        if let Some((left, right)) = line.split_once(" - ") {
            let lf: Vec<&str> = left.split_whitespace().collect();
            let rf: Vec<&str> = right.split_whitespace().collect();
            if lf.len() >= 5 && rf.first().copied() == Some("cgroup") {
                let opts = rf.get(2).copied().unwrap_or("");
                let controllers = lf.get(5).copied().unwrap_or("");
                if opts.split(',').any(|c| c == controller)
                    || (rf.len() > 2 && rf[2].split(',').any(|c| c == controller))
                    || (rf.len() > 1 && rf[1].split(',').any(|c| c == controller))
                    || (opts.is_empty() && controllers.contains(controller))
                {
                    return Some(lf[4].to_string());
                }
            }
        }
    }
    None
}

pub fn cpuset_count(raw: &str) -> u32 {
    let mut total = 0u32;
    for part in raw.trim().split(',') {
        if part.is_empty() {
            continue;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (lo.parse::<u32>(), hi.parse::<u32>()) {
                if b >= a {
                    total += b - a + 1;
                }
            }
        } else if part.parse::<u32>().is_ok() {
            total += 1;
        }
    }
    total
}

pub fn cpuset_count_dir(dir: &str) -> u32 {
    for name in ["cpuset.cpus.effective", "cpuset.cpus"] {
        if let Ok(raw) = fs::read_to_string(format!("{dir}/{name}")) {
            let n = cpuset_count(&raw);
            if n > 0 {
                return n;
            }
        }
    }
    0
}

pub fn cpu_quota_cores(dir: &str) -> Option<f64> {
    if let Ok(raw) = fs::read_to_string(format!("{dir}/cpu.max")) {
        let mut f = raw.split_whitespace();
        if let (Some(q), Some(p)) = (f.next(), f.next()) {
            if q != "max" {
                if let (Ok(q), Ok(p)) = (q.parse::<f64>(), p.parse::<f64>()) {
                    if q > 0.0 && p > 0.0 {
                        return Some(q / p);
                    }
                }
            }
        }
    }
    let q = fs::read_to_string(format!("{dir}/cpu.cfs_quota_us"))
        .ok()?
        .trim()
        .parse::<f64>()
        .ok()?;
    let p = fs::read_to_string(format!("{dir}/cpu.cfs_period_us"))
        .ok()?
        .trim()
        .parse::<f64>()
        .ok()?;
    if q > 0.0 && p > 0.0 {
        Some(q / p)
    } else {
        None
    }
}

fn cpu_cgroup_cores(dir: &str) -> f64 {
    let mut cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let cpuset = cpuset_count_dir(dir) as f64;
    if cpuset > 0.0 && cpuset < cores {
        cores = cpuset;
    }
    if let Some(q) = cpu_quota_cores(dir) {
        if q < cores {
            cores = q;
        }
    }
    // Sub-core quotas stay sub-core, like Go: clamping to 1 would halve
    // the reported usage of a 0.5-core container.
    cores
}

pub fn container_cpu_count(force_use_cgroup: bool) -> Option<u32> {
    if !(force_use_cgroup || detect_lxc()) {
        return None;
    }
    if let Some(dir) = cgroup_v2_dir() {
        let n = cpuset_count_dir(&dir);
        if n > 0 {
            return Some(n);
        }
    }
    if let Some(dir) = cgroup_v1_dir("cpuset") {
        let n = cpuset_count_dir(&dir);
        if n > 0 {
            return Some(n);
        }
    }
    None
}

fn read_cgroup_sample() -> Option<CgroupCpuSample> {
    if let Some(dir) = cgroup_v2_dir() {
        if let Ok(raw) = fs::read_to_string(format!("{dir}/cpu.stat")) {
            let mut map = HashMap::new();
            for line in raw.lines() {
                let mut f = line.split_whitespace();
                if let (Some(k), Some(v)) = (f.next(), f.next()) {
                    if let Ok(v) = v.parse::<u64>() {
                        map.insert(k, v);
                    }
                }
            }
            if let Some(&usage) = map.get("usage_usec") {
                return Some(CgroupCpuSample {
                    usage_usec: usage,
                    user_usec: *map.get("user_usec").unwrap_or(&0),
                    system_usec: *map.get("system_usec").unwrap_or(&0),
                    cores: cpu_cgroup_cores(&dir),
                    at: Instant::now(),
                });
            }
        }
    }
    let dir = cgroup_v1_dir("cpuacct")?;
    let usage_ns = fs::read_to_string(format!("{dir}/cpuacct.usage"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let mut user_usec = 0u64;
    let mut system_usec = 0u64;
    if let Ok(raw) = fs::read_to_string(format!("{dir}/cpuacct.stat")) {
        for line in raw.lines() {
            let mut f = line.split_whitespace();
            if let (Some(k), Some(v)) = (f.next(), f.next()) {
                if let Ok(v) = v.parse::<u64>() {
                    match k {
                        "user" => user_usec = v * 10_000,
                        "system" => system_usec = v * 10_000,
                        _ => {}
                    }
                }
            }
        }
    }
    Some(CgroupCpuSample {
        usage_usec: usage_ns / 1000,
        user_usec,
        system_usec,
        cores: cpu_cgroup_cores(&dir),
        at: Instant::now(),
    })
}

impl CpuCollector {
    pub fn new(force_cgroup: bool) -> Self {
        let mut c = Self {
            force_cgroup,
            is_lxc: detect_lxc(),
            ..Default::default()
        };
        if force_cgroup || c.is_lxc {
            if let Some(sample) = read_cgroup_sample() {
                c.cgroup_samples.insert(60_000, sample);
            }
        }
        if let Ok(content) = fs::read_to_string(proc_root().join("stat")) {
            let (total, cores) = parse_proc_stat(&content);
            c.last_total.insert(60_000, total);
            c.last_cores.insert(60_000, cores);
        }
        c
    }

    fn use_cgroup(&self) -> bool {
        self.force_cgroup || self.is_lxc
    }

    fn cgroup_metrics(&mut self, cache_time_ms: u16) -> Option<CpuMetrics> {
        if !self.use_cgroup() {
            return None;
        }
        let cur = read_cgroup_sample()?;
        let prev = self
            .cgroup_samples
            .get(&cache_time_ms)
            .or_else(|| self.cgroup_samples.get(&60_000))
            .copied();
        self.cgroup_samples.insert(cache_time_ms, cur);
        let Some(prev) = prev else {
            return Some(CpuMetrics {
                from_cgroup: true,
                ..Default::default()
            });
        };
        let elapsed_usec = cur.at.duration_since(prev.at).as_micros() as f64;
        if elapsed_usec <= 0.0 || cur.usage_usec < prev.usage_usec {
            return Some(CpuMetrics {
                from_cgroup: true,
                ..Default::default()
            });
        }
        let cores = if cur.cores > 0.0 { cur.cores } else { 1.0 };
        let window = elapsed_usec * cores;
        let total = clamp_percent((cur.usage_usec - prev.usage_usec) as f64 / window * 100.0);
        let user =
            clamp_percent(cur.user_usec.saturating_sub(prev.user_usec) as f64 / window * 100.0);
        let system =
            clamp_percent(cur.system_usec.saturating_sub(prev.system_usec) as f64 / window * 100.0);
        Some(CpuMetrics {
            total,
            user,
            system,
            idle: clamp_percent(100.0 - total),
            from_cgroup: true,
            ..Default::default()
        })
    }

    pub fn collect(&mut self, cache_time_ms: u16) -> CpuMetrics {
        self.collect_with_cores(cache_time_ms).0
    }

    /// Total metrics and per-core usage from a single /proc/stat
    /// read+parse (previously collect() and per_core_usage() each did
    /// their own, doubling the cost of the hottest collector).
    pub fn collect_with_cores(&mut self, cache_time_ms: u16) -> (CpuMetrics, Vec<u8>) {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let _ = cache_time_ms;
            let (total, cores) = crate::monitoring::platform::cpu_usage();
            let total = clamp_percent(total);
            return (
                CpuMetrics {
                    total,
                    idle: clamp_percent(100.0 - total),
                    ..Default::default()
                },
                cores,
            );
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
        if let Some(metrics) = self.cgroup_metrics(cache_time_ms) {
            return (metrics, Vec::new());
        }
        let content = fs::read_to_string(proc_root().join("stat")).unwrap_or_default();
        let (current, current_cores) = parse_proc_stat(&content);
        let prev = self
            .last_total
            .get(&cache_time_ms)
            .or_else(|| self.last_total.get(&60_000))
            .copied()
            .unwrap_or_default();
        self.last_total.insert(cache_time_ms, current);
        let metrics = metrics_from_times(prev, current);

        let previous = self
            .last_cores
            .get(&cache_time_ms)
            .or_else(|| self.last_cores.get(&60_000))
            .cloned()
            .unwrap_or_default();
        let len = previous.len().min(current_cores.len());
        let mut usage = Vec::with_capacity(len);
        for i in 0..len {
            usage.push(calculate_busy(previous[i], current_cores[i]).round() as u8);
        }
        self.last_cores.insert(cache_time_ms, current_cores);
        (metrics, usage)
        }
    }

    pub fn per_core_usage(&mut self, cache_time_ms: u16) -> Vec<u8> {
        self.collect_with_cores(cache_time_ms).1
    }

    pub fn cpu_breakdown(metrics: &CpuMetrics) -> Vec<f64> {
        [
            metrics.user,
            metrics.system,
            metrics.iowait,
            metrics.steal,
            metrics.idle,
            metrics.irq,
            metrics.softirq,
            metrics.nice,
        ]
        .iter()
        .map(|v| crate::config::round_two(*v))
        .collect()
    }
}
