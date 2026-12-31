use crate::config::{bytes_to_gigabytes, bytes_to_megabytes, etc_root, get_env, proc_root, round_two};
use crate::wire::FsStats;
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default)]
pub struct DiskCounter {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_time: u64,
    pub write_time: u64,
    pub io_time: u64,
    pub weighted_io: u64,
    pub read_count: u64,
    pub write_count: u64,
    pub at: Option<Instant>,
}

#[derive(Clone, Debug)]
struct TrackedFs {
    mountpoint: String,
    fstype: String,
    root: bool,
    custom_name: String,
    fs: FsStats,
}

#[derive(Clone, Debug, Default)]
pub struct DiskResult {
    pub root_total_gb: f64,
    pub root_used_gb: f64,
    pub root_pct: f64,
    pub root_inodes_total: f64,
    pub root_inodes_used: f64,
    pub root_name: String,
    pub extra: BTreeMap<String, FsStats>,
    pub disk_io: [u64; 2],
    pub disk_io_total: [u64; 2],
    pub disk_io_stats: [f64; 6],
}

pub fn parse_diskstats(content: &str) -> BTreeMap<String, DiskCounter> {
    let mut out = BTreeMap::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        let name = fields[2].to_string();
        // /proc/diskstats: major minor name reads_completed reads_merged sectors_read
        // ms_reading writes_completed writes_merged sectors_written ms_writing
        // in_progress ms_io weighted_ms
        let p = |i: usize| {
            fields
                .get(i)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let sectors_read = p(5);
        let sectors_written = p(9);
        out.insert(
            name,
            DiskCounter {
                read_bytes: sectors_read.saturating_mul(512),
                write_bytes: sectors_written.saturating_mul(512),
                read_time: p(6),
                write_time: p(10),
                io_time: p(12),
                weighted_io: p(13),
                read_count: p(3),
                write_count: p(7),
                at: None,
            },
        );
    }
    out
}

pub fn read_diskstats() -> BTreeMap<String, DiskCounter> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::disks()
            .into_iter()
            .map(|d| {
                (
                    d.name,
                    DiskCounter {
                        read_bytes: d.read_total,
                        write_bytes: d.write_total,
                        ..Default::default()
                    },
                )
            })
            .collect();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    fs::read_to_string(proc_root().join("diskstats"))
        .map(|s| parse_diskstats(&s))
        .unwrap_or_default()
}

#[derive(Clone, Debug)]
struct MountEntry {
    device: String,
    mountpoint: String,
    fstype: String,
}

fn unescape_mount(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &s[i + 1..i + 4];
            if let Ok(v) = u8::from_str_radix(oct, 8) {
                out.push(v as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn parse_mounts() -> Vec<MountEntry> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::disks()
            .into_iter()
            .filter(|d| d.total > 0)
            .map(|d| MountEntry {
                device: d.name,
                mountpoint: d.mountpoint.trim_end_matches(['/', '\\']).to_string(),
                fstype: d.fstype,
            })
            .map(|mut e| {
                if e.mountpoint.is_empty() {
                    e.mountpoint = "/".to_string();
                }
                e
            })
            .collect();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    let content = fs::read_to_string(proc_root().join("self/mounts"))
        .or_else(|_| fs::read_to_string(proc_root().join("mounts")))
        .unwrap_or_default();
    let mut entries = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        entries.push(MountEntry {
            device: unescape_mount(fields[0]),
            mountpoint: unescape_mount(fields[1]),
            fstype: fields[2].to_string(),
        });
    }
    entries
    }
}

fn is_pseudo_fs(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "tmpfs"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "autofs"
            | "binfmt_misc"
            | "rpc_pipefs"
            | "nsfs"
            | "overlay"
            | "squashfs"
            | "efivarfs"
            | "ramfs"
    )
}

fn parse_filesystem_entry(entry: &str) -> (String, String) {
    let entry = entry.trim();
    if let Some((device, custom)) = entry.split_once("__") {
        (device.trim().to_string(), custom.trim().to_string())
    } else {
        (entry.to_string(), String::new())
    }
}

pub fn root_mountpoint() -> String {
    #[cfg(target_os = "windows")]
    {
        return std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    }
    #[cfg(not(target_os = "windows"))]
    {
    if let Ok(content) = fs::read_to_string(etc_root().join("os-release")) {
        if (content.contains("fedora") && content.contains("silverblue"))
            || content.contains("coreos")
            || content.contains("flatcar")
            || content.contains("rhel-atomic")
            || content.contains("centos-atomic")
        {
            if Path::new("/sysroot").exists() {
                return "/sysroot".to_string();
            }
        }
    }
    if Path::new("/run/ostree").exists() && Path::new("/sysroot").exists() {
        return "/sysroot".to_string();
    }
    "/".to_string()
    }
}

fn normalize_device(value: &str) -> String {
    let name = value.trim();
    match Path::new(name).file_name().and_then(|n| n.to_str()) {
        Some(base) if base != "." && !base.is_empty() => base.to_string(),
        _ => name.to_string(),
    }
}

fn prefix_related(a: &str, b: &str) -> bool {
    !a.is_empty() && !b.is_empty() && a != b && (a.starts_with(b) || b.starts_with(a))
}

fn find_io_device(filesystem: &str, counters: &BTreeMap<String, DiskCounter>) -> Option<String> {
    let target = normalize_device(filesystem);
    if target.is_empty() {
        return None;
    }
    for name in counters.keys() {
        if normalize_device(name) == target {
            return Some(name.clone());
        }
    }
    let mut best: Option<(String, u64, u64)> = None;
    for (name, d) in counters {
        if prefix_related(&normalize_device(name), &target) {
            let bytes = d.read_bytes.saturating_add(d.write_bytes);
            let ops = d.read_count.saturating_add(d.write_count);
            if best
                .as_ref()
                .map(|(bn, bb, bo)| {
                    bytes > *bb || (bytes == *bb && (ops > *bo || (ops == *bo && name < bn)))
                })
                .unwrap_or(true)
            {
                best = Some((name.clone(), bytes, ops));
            }
        }
    }
    best.map(|(n, _, _)| n)
}

pub fn statvfs_usage(mountpoint: &str) -> Option<(u64, u64, f64, f64, f64)> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let target = mountpoint.trim_end_matches(['/', '\\']);
        let disk = crate::monitoring::platform::disks().into_iter().find(|d| {
            d.mountpoint.trim_end_matches(['/', '\\']) == target || d.name == mountpoint
        })?;
        let used = disk.total.saturating_sub(disk.available);
        let pct = if disk.total > 0 {
            round_two(used as f64 / disk.total as f64 * 100.0)
        } else {
            0.0
        };
        return Some((disk.total, used, pct, 0.0, 0.0));
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    let c = CString::new(mountpoint).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    // gopsutil disk.Usage: Used = Total - Free (f_bfree, includes reserved
    // blocks), UsedPercent = Used / (Used + Available). Using f_bavail for
    // Used over-reports by the reserved-block margin.
    let free = (st.f_bfree as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    let used = total.saturating_sub(free);
    let pct = if total > 0 {
        round_two(used as f64 / (used + avail) as f64 * 100.0)
    } else {
        0.0
    };
    let inodes_total = st.f_files as f64;
    let inodes_used = (st.f_files as u64).saturating_sub(st.f_ffree as u64) as f64;
    Some((total, used, pct, inodes_total, inodes_used))
    }
}

fn io_time_delta(current: u64, previous: u64) -> u64 {
    if current >= previous {
        current - previous
    } else if previous <= u32::MAX as u64 {
        current.wrapping_add((u32::MAX as u64 + 1) - previous)
    } else {
        0
    }
}

pub struct DiskCollector {
    fs_stats: BTreeMap<String, TrackedFs>,
    fs_names: Vec<String>,
    disk_prev: HashMap<u16, HashMap<String, DiskCounter>>,
    baseline: HashMap<String, DiskCounter>,
    disk_usage_cache: Duration,
    last_disk_usage_update: Option<Instant>,
}

impl DiskCollector {
    pub fn new() -> Self {
        let mut c = Self {
            fs_stats: BTreeMap::new(),
            fs_names: Vec::new(),
            disk_prev: HashMap::new(),
            baseline: HashMap::new(),
            disk_usage_cache: get_env("DISK_USAGE_CACHE")
                .and_then(|v| crate::config::parse_duration(&v))
                .unwrap_or(Duration::ZERO),
            last_disk_usage_update: None,
        };
        c.initialize();
        c
    }

    fn initialize(&mut self) {
        let counters = read_diskstats();
        let root_mp = root_mountpoint();
        let mounts = parse_mounts();
        let configured = get_env("FILESYSTEM").unwrap_or_default();
        let (configured_dev, configured_name) = parse_filesystem_entry(&configured);
        let mut has_root = false;

        if !configured_dev.is_empty() {
            if let Some(p) = mounts.iter().find(|m| {
                m.mountpoint == configured_dev
                    || normalize_device(&m.device) == normalize_device(&configured_dev)
                    || prefix_related(
                        &normalize_device(&m.device),
                        &normalize_device(&configured_dev),
                    )
            }) {
                let key = find_io_device(&p.device, &counters)
                    .unwrap_or_else(|| normalize_device(&p.device));
                self.add_fs(key, &p.mountpoint, &p.fstype, true, &configured_name);
                has_root = true;
            } else if let Some(key) = find_io_device(&configured_dev, &counters) {
                self.add_fs(key.clone(), &root_mp, "", true, &configured_name);
                has_root = true;
            }
        }

        if let Some(extra) = get_env("EXTRA_FILESYSTEMS") {
            for entry in extra.split(',') {
                let (fs_entry, custom) = parse_filesystem_entry(entry);
                if fs_entry.is_empty() {
                    continue;
                }
                if let Some(p) = mounts
                    .iter()
                    .find(|m| m.mountpoint == fs_entry || m.device.ends_with(&fs_entry))
                {
                    let key = find_io_device(&p.device, &counters)
                        .unwrap_or_else(|| normalize_device(&p.device));
                    self.add_fs(key, &p.mountpoint, &p.fstype, false, &custom);
                } else if statvfs_usage(&fs_entry).is_some() {
                    let key = normalize_device(&fs_entry);
                    self.add_fs(key, &fs_entry, "", false, &custom);
                }
            }
        }

        for m in &mounts {
            if !has_root && m.mountpoint == root_mp {
                if let Some(key) = find_io_device(&m.device, &counters) {
                    self.add_fs(key, &m.mountpoint, &m.fstype, true, "");
                    has_root = true;
                }
            }
            if let Some(parent) = Path::new(&m.mountpoint).parent() {
                if parent == Path::new("/extra-filesystems") && !is_pseudo_fs(&m.fstype) {
                    let (folder_dev, custom) = parse_filesystem_entry(
                        Path::new(&m.mountpoint)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(""),
                    );
                    let raw_dev = if m.device.trim().is_empty() {
                        folder_dev
                    } else {
                        m.device.trim().to_string()
                    };
                    let key = find_io_device(&raw_dev, &counters)
                        .unwrap_or_else(|| normalize_device(&raw_dev));
                    self.add_fs(key, &m.mountpoint, &m.fstype, false, &custom);
                }
            }
        }

        if let Ok(entries) = fs::read_dir("/extra-filesystems") {
            let existing: std::collections::HashSet<String> = self
                .fs_stats
                .values()
                .map(|f| f.mountpoint.clone())
                .collect();
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    let folder = entry.file_name().to_string_lossy().to_string();
                    let mountpoint = format!("/extra-filesystems/{folder}");
                    if existing.contains(&mountpoint) {
                        continue;
                    }
                    let (dev, custom) = parse_filesystem_entry(&folder);
                    let fstype = mounts
                        .iter()
                        .find(|m| m.mountpoint == mountpoint)
                        .map(|m| m.fstype.clone())
                        .unwrap_or_default();
                    self.add_fs(dev, &mountpoint, &fstype, false, &custom);
                }
            }
        }

        if !has_root {
            let key = counters
                .iter()
                .max_by_key(|(_, d)| {
                    (
                        d.read_bytes.saturating_add(d.write_bytes),
                        d.read_count.saturating_add(d.write_count),
                    )
                })
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| "root".to_string());
            let fstype = mounts
                .iter()
                .find(|m| m.mountpoint == root_mp)
                .map(|m| m.fstype.clone())
                .unwrap_or_default();
            self.add_fs(key, &root_mp, &fstype, true, "");
        }

        // Prune extra filesystems duplicating root capacity/usage.
        if let Some(root) = self.fs_stats.values().find(|f| f.root).cloned() {
            if let (Some((rt, ru, _, _, _)), Some(rp)) = (
                statvfs_usage(&root.mountpoint),
                Some(root.mountpoint.clone()),
            ) {
                let _ = rp;
                let to_remove: Vec<String> = self
                    .fs_stats
                    .iter()
                    .filter(|(_, f)| !f.root)
                    .filter_map(|(k, f)| {
                        let (t, u, _, _, _) = statvfs_usage(&f.mountpoint)?;
                        let tol = 16 * 1024 * 1024u64;
                        if rt.abs_diff(t) <= tol && ru.abs_diff(u) <= tol {
                            Some(k.clone())
                        } else {
                            None
                        }
                    })
                    .collect();
                for k in to_remove {
                    self.fs_stats.remove(&k);
                }
            }
        }

        // Seed I/O counters.
        self.fs_names.clear();
        let now = Instant::now();
        for (key, stats) in self.fs_stats.iter_mut() {
            if let Some(d) = counters.get(key).copied() {
                stats.fs.total_read = d.read_bytes;
                stats.fs.total_write = d.write_bytes;
                let mut snap = d;
                snap.at = Some(now);
                self.baseline.insert(key.clone(), snap);
                self.fs_names.push(key.clone());
            }
        }
    }

    fn add_fs(
        &mut self,
        key: String,
        mountpoint: &str,
        fstype: &str,
        root: bool,
        custom_name: &str,
    ) {
        if key.is_empty() || self.fs_stats.contains_key(&key) {
            return;
        }
        self.fs_stats.insert(
            key,
            TrackedFs {
                mountpoint: mountpoint.to_string(),
                fstype: fstype.to_string(),
                root,
                custom_name: custom_name.to_string(),
                fs: FsStats {
                    root,
                    mountpoint: mountpoint.to_string(),
                    name: custom_name.to_string(),
                    ..Default::default()
                },
            },
        );
    }

    pub fn collect(&mut self, cache_time_ms: u16) -> DiskResult {
        let mut result = DiskResult::default();
        let cache_extra = !self.disk_usage_cache.is_zero()
            && self
                .last_disk_usage_update
                .map(|t| t.elapsed() < self.disk_usage_cache)
                .unwrap_or(false);

        for stats in self.fs_stats.values_mut() {
            if cache_extra && !stats.root {
                continue;
            }
            stats.fs.inodes_total = 0.0;
            stats.fs.inodes_used = 0.0;
            match statvfs_usage(&stats.mountpoint) {
                Some((total, used, pct, inodes_total, inodes_used)) => {
                    stats.fs.disk_total = bytes_to_gigabytes(total);
                    stats.fs.disk_used = bytes_to_gigabytes(used);
                    if stats.fstype != "zfs" {
                        stats.fs.inodes_total = inodes_total;
                        stats.fs.inodes_used = inodes_used;
                    }
                    if stats.root {
                        result.root_total_gb = stats.fs.disk_total;
                        result.root_used_gb = stats.fs.disk_used;
                        result.root_pct = pct;
                        result.root_inodes_total = stats.fs.inodes_total;
                        result.root_inodes_used = stats.fs.inodes_used;
                        if !stats.custom_name.is_empty() {
                            result.root_name = stats.custom_name.clone();
                        }
                    }
                }
                None => {
                    stats.fs.disk_total = 0.0;
                    stats.fs.disk_used = 0.0;
                    stats.fs.disk_read_bytes = 0;
                    stats.fs.disk_write_bytes = 0;
                    stats.fs.total_read = 0;
                    stats.fs.total_write = 0;
                }
            }
        }
        if !cache_extra {
            self.last_disk_usage_update = Some(Instant::now());
        }

        let counters = read_diskstats();
        let now = Instant::now();
        let prev_map = self.disk_prev.entry(cache_time_ms).or_default();
        for name in self.fs_names.clone() {
            let Some(d) = counters.get(&name).copied() else {
                continue;
            };
            let prev = if let Some(p) = prev_map.get(&name).copied() {
                p
            } else if let Some(p) = self.baseline.get(&name).copied() {
                p
            } else {
                d
            };
            let first_sample = !prev_map.contains_key(&name);
            let ms_elapsed = prev
                .at
                .map(|t| now.duration_since(t).as_millis() as u64)
                .unwrap_or(0);
            let mut snap = d;
            snap.at = Some(now);
            prev_map.insert(name.clone(), snap);
            if ms_elapsed < 100 || (first_sample && ms_elapsed < cache_time_ms as u64 / 2) {
                continue;
            }
            let read_delta = d.read_bytes.saturating_sub(prev.read_bytes);
            let write_delta = d.write_bytes.saturating_sub(prev.write_bytes);
            let read_bps = read_delta.saturating_mul(1000) / ms_elapsed;
            let write_bps = write_delta.saturating_mul(1000) / ms_elapsed;
            let read_mb = bytes_to_megabytes(read_bps as f64);
            let write_mb = bytes_to_megabytes(write_bps as f64);
            if read_mb > 50_000.0 || write_mb > 50_000.0 {
                continue;
            }
            let delta_read_time = io_time_delta(d.read_time, prev.read_time);
            let delta_write_time = io_time_delta(d.write_time, prev.write_time);
            let read_time_pct = round_two(delta_read_time as f64 / ms_elapsed as f64 * 100.0);
            let write_time_pct = round_two(delta_write_time as f64 / ms_elapsed as f64 * 100.0);
            let io_util = round_two(
                io_time_delta(d.io_time, prev.io_time) as f64 / ms_elapsed as f64 * 100.0,
            );
            let weighted = round_two(
                io_time_delta(d.weighted_io, prev.weighted_io) as f64 / ms_elapsed as f64 * 100.0,
            );
            let delta_rc = d.read_count.saturating_sub(prev.read_count);
            let delta_wc = d.write_count.saturating_sub(prev.write_count);
            let r_await = if delta_rc > 0 {
                round_two(delta_read_time as f64 / delta_rc as f64)
            } else {
                0.0
            };
            let w_await = if delta_wc > 0 {
                round_two(delta_write_time as f64 / delta_wc as f64)
            } else {
                0.0
            };
            self.baseline.insert(name.clone(), snap);
            if let Some(stats) = self.fs_stats.get_mut(&name) {
                stats.fs.total_read = d.read_bytes;
                stats.fs.total_write = d.write_bytes;
                stats.fs.disk_read_bytes = read_bps;
                stats.fs.disk_write_bytes = write_bps;
                stats.fs.disk_io_stats = [
                    read_time_pct,
                    write_time_pct,
                    io_util,
                    r_await,
                    w_await,
                    weighted,
                ];
                if stats.root {
                    result.disk_io = [read_bps, write_bps];
                    result.disk_io_total = [d.read_bytes, d.write_bytes];
                    result.disk_io_stats = [
                        read_time_pct,
                        write_time_pct,
                        io_util,
                        r_await,
                        w_await,
                        weighted,
                    ];
                }
            }
        }

        for (name, stats) in &self.fs_stats {
            if stats.root || stats.fs.disk_total <= 0.0 {
                continue;
            }
            let key = if stats.custom_name.is_empty() {
                name.clone()
            } else {
                stats.custom_name.clone()
            };
            result.extra.insert(key, stats.fs.clone());
        }
        result
    }
}
