use crate::config::{
    bytes_to_gigabytes, bytes_to_megabytes, etc_root, get_env, proc_root, round_two, sys_root,
};
use crate::wire::FsStats;
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct DiskCounter {
    pub label: String,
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
    // Every tracked filesystem as (device key, mountpoint) with a known
    // total, root included, for storage duplicate-chart matching.
    pub filesystems: Vec<(String, String)>,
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
                label: String::new(),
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
    {
        let mut counters = fs::read_to_string(proc_root().join("diskstats"))
            .map(|s| parse_diskstats(&s))
            .unwrap_or_default();
        // Device-mapper label (e.g. ubuntu--vg-ubuntu--lv for dm-0), like
        // gopsutil's Label; find_io_device matches on it as well as the name.
        for (name, counter) in counters.iter_mut() {
            if let Ok(label) = fs::read_to_string(sys_root().join(format!("block/{name}/dm/name")))
            {
                counter.label = label.trim().to_string();
            }
        }
        counters
    }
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
    // gopsutil Partitions: HOST_PROC_MOUNTINFO's directory wins with no
    // fallback, else $HOST_PROC/1 (host init's mounts), else self.
    let mount_roots: Vec<std::path::PathBuf> =
        match get_env("HOST_PROC_MOUNTINFO").filter(|v| !v.is_empty()) {
            Some(path) => vec![Path::new(&path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default()],
            None => vec![proc_root().join("1"), proc_root().join("self")],
        };
    for root in &mount_roots {
        if let Ok(content) = fs::read_to_string(root.join("mountinfo")) {
            return parse_mountinfo(
                &content,
                |device| {
                    fs::canonicalize(device)
                        .ok()
                        .map(|p| p.display().to_string())
                },
                |block_id| {
                    fs::read_link(sys_root().join(format!("dev/block/{block_id}")))
                        .ok()
                        .and_then(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .map(str::to_string)
                        })
                },
            );
        }
        if let Ok(content) = fs::read_to_string(root.join("mounts")) {
            return parse_mounts_content(&content);
        }
    }
    Vec::new()
    }
}


fn parse_mounts_content(content: &str) -> Vec<MountEntry> {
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

// gopsutil Partitions (mountinfo): device is the mount source when it is a
// path, else the root dir for virtual filesystems; bind mounts reuse the
// first device seen for their block device id. /dev/mapper/* is symlink
// resolved to /dev/dm-N and /dev/root is resolved through /sys/dev/block.
fn parse_mountinfo(
    content: &str,
    resolve_mapper: impl Fn(&str) -> Option<String>,
    resolve_root: impl Fn(&str) -> Option<String>,
) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    let mut seen: HashMap<String, String> = HashMap::new();
    for line in content.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = before.split_whitespace().collect();
        let fs_fields: Vec<&str> = after.split_whitespace().collect();
        if fields.len() < 5 || fs_fields.len() < 2 {
            continue;
        }
        let block_id = fields[2];
        let root_dir = fields[3];
        let mountpoint = unescape_mount(fields[4]);
        let fstype = fs_fields[0].to_string();
        let source = fs_fields[1];
        let mut device = if source.starts_with('/') || root_dir == "/" {
            source.to_string()
        } else {
            root_dir.to_string()
        };
        if let Some(first) = seen.get(block_id) {
            device = first.clone();
        } else {
            seen.insert(block_id.to_string(), device.clone());
        }
        if device.starts_with("/dev/mapper/") {
            if let Some(resolved) = resolve_mapper(&device) {
                device = resolved;
            }
        }
        if device == "/dev/root" {
            if let Some(name) = resolve_root(block_id) {
                device = format!("/dev/{name}");
            }
        }
        entries.push(MountEntry {
            device,
            mountpoint,
            fstype,
        });
    }
    entries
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
        Some(base) if base != "." => base.to_string(),
        _ if name.is_empty() || name == "." => String::new(),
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
    let mut best: Option<(String, u64, u64)> = None;
    for (name, d) in counters {
        let label = normalize_device(&d.label);
        if normalize_device(name) == target || (!label.is_empty() && label == target) {
            return Some(name.clone());
        }
        if prefix_related(&normalize_device(name), &target)
            || (!label.is_empty() && prefix_related(&label, &target))
        {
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

// Go registerFilesystemStats key resolution: basename first, then the
// symlink-resolved basename (device-mapper mounts like /dev/vg/lv or
// /dev/mapper/vg-lv resolve to dm-N), then prefix/label matching. Root
// also falls back to the FILESYSTEM setting; extra filesystems under
// /extra-filesystems prefer the folder device. An unmapped filesystem
// keeps its basename key instead of guessing another device.
fn resolve_fs_key(
    device: &str,
    mountpoint: &str,
    root: bool,
    filesystem: &str,
    counters: &BTreeMap<String, DiskCounter>,
    resolve_link: impl Fn(&str) -> Option<String>,
) -> String {
    #[cfg(target_os = "windows")]
    {
        let _ = (mountpoint, root, filesystem, counters, &resolve_link);
        return device.trim().to_string();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut key = normalize_device(device);
        let mut resolved_key = String::new();
        if device.starts_with('/') {
            if let Some(resolved) = resolve_link(device) {
                let base = normalize_device(&resolved);
                if base != key {
                    resolved_key = base;
                }
            }
        }
        if root {
            if !counters.contains_key(&key) {
                if let Some(matched) = find_io_device(&key, counters)
                    .or_else(|| find_io_device(&resolved_key, counters))
                    .or_else(|| {
                        if filesystem.is_empty() {
                            None
                        } else {
                            find_io_device(filesystem, counters)
                        }
                    })
                {
                    key = matched;
                }
            }
        } else if !counters.contains_key(&key) {
            if mountpoint.starts_with("/extra-filesystems") {
                let folder = Path::new(mountpoint)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                let (folder_device, _) = parse_filesystem_entry(folder);
                if !folder_device.is_empty() {
                    if let Some(matched) = find_io_device(&folder_device, counters) {
                        key = matched;
                    }
                }
            }
            if !counters.contains_key(&key) {
                if let Some(matched) = find_io_device(&key, counters)
                    .or_else(|| find_io_device(&resolved_key, counters))
                {
                    key = matched;
                }
            }
        }
        key
    }
}

fn is_root_fallback(m: &MountEntry, root_mp: &str) -> bool {
    m.mountpoint == root_mp
        || (matches!(
            m.mountpoint.as_str(),
            "/etc/hosts" | "/etc/resolv.conf" | "/etc/hostname"
        ) && m.device.starts_with("/dev"))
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

// ZFS dataset usage from `zfs list`: total is used+avail, because statfs
// excludes child datasets. Inodes stay zero (allocated on demand).
fn zfs_usage_override(
    usage: &HashMap<String, (u64, u64)>,
    mountpoint: &str,
) -> Option<(u64, u64, f64)> {
    let (used, avail) = usage.get(mountpoint)?;
    let total = used.saturating_add(*avail);
    let pct = if total > 0 {
        round_two(*used as f64 / total as f64 * 100.0)
    } else {
        0.0
    };
    Some((total, *used, pct))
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

    // Register a filesystem under its resolved I/O key; false if the key
    // is already tracked.
    fn register_fs(
        &mut self,
        device: &str,
        mountpoint: &str,
        fstype: &str,
        root: bool,
        custom_name: &str,
        filesystem: &str,
        counters: &BTreeMap<String, DiskCounter>,
    ) -> bool {
        let key = resolve_fs_key(device, mountpoint, root, filesystem, counters, |d| {
            fs::canonicalize(d).ok().map(|p| p.display().to_string())
        });
        if root && !counters.contains_key(&key) {
            log::warn!("Root I/O unmapped; set FILESYSTEM device={device} mountpoint={mountpoint}");
        }
        if key.is_empty() || self.fs_stats.contains_key(&key) {
            return false;
        }
        self.add_fs(key, mountpoint, fstype, root, custom_name);
        true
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
                let p = p.clone();
                self.register_fs(
                    &p.device,
                    &p.mountpoint,
                    &p.fstype,
                    true,
                    &configured_name,
                    &configured_dev,
                    &counters,
                );
                has_root = true;
            } else if let Some(key) = find_io_device(&configured_dev, &counters) {
                self.add_fs(key, &root_mp, "", true, &configured_name);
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
                    let p = p.clone();
                    self.register_fs(
                        &p.device,
                        &p.mountpoint,
                        &p.fstype,
                        false,
                        &custom,
                        &configured_dev,
                        &counters,
                    );
                } else if statvfs_usage(&fs_entry).is_some() {
                    let device = normalize_device(&fs_entry);
                    self.register_fs(
                        &device,
                        &fs_entry,
                        "",
                        false,
                        &custom,
                        &configured_dev,
                        &counters,
                    );
                }
            }
        }

        for m in &mounts {
            if !has_root && is_root_fallback(m, &root_mp) {
                // Resolve the I/O device first; an already-tracked extra
                // filesystem for it is promoted to root instead of guessed.
                if let Some(key) = find_io_device(&m.device, &counters).or_else(|| {
                    let resolved = fs::canonicalize(&m.device)
                        .ok()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    find_io_device(&resolved, &counters)
                }) {
                    if let Some(stats) = self.fs_stats.get_mut(&key) {
                        stats.root = true;
                        stats.fs.root = true;
                        stats.mountpoint = m.mountpoint.clone();
                        stats.fs.mountpoint = m.mountpoint.clone();
                        has_root = true;
                    } else {
                        has_root = self.register_fs(
                            &key,
                            &m.mountpoint,
                            &m.fstype,
                            true,
                            "",
                            &configured_dev,
                            &counters,
                        );
                    }
                }
            }
            // Direct children of /extra-filesystems only, including
            // tmpfs/overlay mounts keyed by device name like Go.
            if Path::new(&m.mountpoint).parent() == Some(Path::new("/extra-filesystems")) {
                let (folder_dev, custom) = parse_filesystem_entry(
                    Path::new(&m.mountpoint)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(""),
                );
                let device = if m.device.trim().is_empty() {
                    folder_dev
                } else {
                    m.device.trim().to_string()
                };
                self.register_fs(
                    &device,
                    &m.mountpoint,
                    &m.fstype,
                    false,
                    &custom,
                    &configured_dev,
                    &counters,
                );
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
                    self.register_fs(
                        &dev,
                        &mountpoint,
                        &fstype,
                        false,
                        &custom,
                        &configured_dev,
                        &counters,
                    );
                }
            }
        }

        if !has_root {
            // Last resort only when no root partition was identified at
            // all (e.g. ZFS dataset names unrelated to disk names).
            let mut key = counters
                .iter()
                .max_by(|(an, a), (bn, b)| {
                    (
                        a.read_bytes.saturating_add(a.write_bytes),
                        a.read_count.saturating_add(a.write_count),
                    )
                        .cmp(&(
                            b.read_bytes.saturating_add(b.write_bytes),
                            b.read_count.saturating_add(b.write_count),
                        ))
                        .then_with(|| bn.cmp(an))
                })
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| normalize_device(&root_mp));
            if self.fs_stats.contains_key(&key) {
                key = "root".to_string();
            }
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
            if let Some(d) = counters.get(key).cloned() {
                stats.fs.total_read = d.read_bytes;
                stats.fs.total_write = d.write_bytes;
                let mut snap = d.clone();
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

    pub fn collect(
        &mut self,
        cache_time_ms: u16,
        zfs_usage: &HashMap<String, (u64, u64)>,
    ) -> DiskResult {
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
            let zfs = zfs_usage_override(zfs_usage, &stats.mountpoint);
            if zfs.is_some() {
                // Datasets have no diskstats entry; Go excludes them from
                // I/O tracking entirely.
                stats.fs.disk_read_bytes = 0;
                stats.fs.disk_write_bytes = 0;
                stats.fs.total_read = 0;
                stats.fs.total_write = 0;
                stats.fs.disk_io_stats = [0.0; 6];
            }
            let usage = match zfs {
                Some((total, used, pct)) => Some((total, used, pct, 0.0, 0.0)),
                None => statvfs_usage(&stats.mountpoint),
            };
            match usage {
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
            if self
                .fs_stats
                .get(&name)
                .map(|stats| zfs_usage.contains_key(&stats.mountpoint))
                .unwrap_or(false)
            {
                continue;
            }
            let Some(d) = counters.get(&name).cloned() else {
                continue;
            };
            let prev = if let Some(p) = prev_map.get(&name).cloned() {
                p
            } else if let Some(p) = self.baseline.get(&name).cloned() {
                p
            } else {
                d.clone()
            };
            let first_sample = !prev_map.contains_key(&name);
            let ms_elapsed = prev
                .at
                .map(|t| now.duration_since(t).as_millis() as u64)
                .unwrap_or(0);
            let mut snap = d.clone();
            snap.at = Some(now);
            prev_map.insert(name.clone(), snap.clone());
            if ms_elapsed < 100 || (first_sample && ms_elapsed < cache_time_ms as u64 / 2) {
                continue;
            }
            // Counter reset (device re-added): Go's unsigned delta
            // trips the sanity check and the prior rate is retained
            // for one sample instead of reporting 0.
            if d.read_bytes < prev.read_bytes || d.write_bytes < prev.write_bytes {
                self.baseline.insert(name.clone(), snap);
                if let Some(stats) = self.fs_stats.get(&name) {
                    if stats.root {
                        result.disk_io = [stats.fs.disk_read_bytes, stats.fs.disk_write_bytes];
                        result.disk_io_total = [stats.fs.total_read, stats.fs.total_write];
                        result.disk_io_stats = stats.fs.disk_io_stats;
                    }
                }
                continue;
            }
            let read_delta = d.read_bytes - prev.read_bytes;
            let write_delta = d.write_bytes - prev.write_bytes;
            let read_bps = read_delta.saturating_mul(1000) / ms_elapsed;
            let write_bps = write_delta.saturating_mul(1000) / ms_elapsed;
            let read_mb = bytes_to_megabytes(read_bps as f64);
            let write_mb = bytes_to_megabytes(write_bps as f64);
            if read_mb > 50_000.0 || write_mb > 50_000.0 {
                self.baseline.insert(name.clone(), snap);
                if let Some(stats) = self.fs_stats.get(&name) {
                    if stats.root {
                        result.disk_io = [stats.fs.disk_read_bytes, stats.fs.disk_write_bytes];
                        result.disk_io_total = [stats.fs.total_read, stats.fs.total_write];
                        result.disk_io_stats = stats.fs.disk_io_stats;
                    }
                }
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
            if stats.fs.disk_total > 0.0 {
                result
                    .filesystems
                    .push((name.clone(), stats.mountpoint.clone()));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(names: &[(&str, &str)]) -> BTreeMap<String, DiskCounter> {
        names
            .iter()
            .map(|(name, label)| {
                (
                    name.to_string(),
                    DiskCounter {
                        label: label.to_string(),
                        read_bytes: 100,
                        ..Default::default()
                    },
                )
            })
            .collect()
    }

    #[test]
    fn mountinfo_resolves_mapper_and_root() {
        let content = "\
36 35 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw,errors=remount-ro
37 36 8:1 / /boot rw,relatime shared:2 - ext4 /dev/root rw
38 36 0:32 / /extra-filesystems/cache rw,nosuid shared:3 - tmpfs tmpfs rw,size=1024k
39 36 0:33 / /extra-filesystems/docker rw,relatime shared:4 - overlay overlay rw
40 36 253:0 /var/lib/docker /extra-filesystems/bind rw,relatime shared:5 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw
";
        let mounts = parse_mountinfo(
            content,
            |_| Some("/dev/dm-0".to_string()),
            |id| (id == "8:1").then(|| "sda1".to_string()),
        );
        assert_eq!(mounts[0].device, "/dev/dm-0");
        assert_eq!(mounts[1].device, "/dev/sda1");
        assert_eq!(mounts[2].device, "tmpfs");
        assert_eq!(mounts[3].device, "overlay");
        // bind mount reuses first device for the block id, then resolves
        assert_eq!(mounts[4].device, "/dev/dm-0");
    }

    // Linux device-key semantics; Windows keys are the device as-is.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn root_key_resolves_symlink_and_label() {
        let c = counters(&[("dm-0", "ubuntu--vg-ubuntu--lv"), ("sda", "")]);
        // /dev/vg/lv -> /dev/dm-0 via symlink chain
        let key = resolve_fs_key("/dev/ubuntu-vg/ubuntu-lv", "/", true, "", &c, |_| {
            Some("/dev/dm-0".to_string())
        });
        assert_eq!(key, "dm-0");
        // symlink target unavailable (confined container): dm label matches
        let key = resolve_fs_key(
            "/dev/mapper/ubuntu--vg-ubuntu--lv",
            "/",
            true,
            "",
            &c,
            |_| None,
        );
        assert_eq!(key, "dm-0");
        // unmapped root keeps its basename, no most-active guessing here
        let key = resolve_fs_key("/dev/nvme9n1p2", "/", true, "", &c, |_| None);
        assert_eq!(key, "nvme9n1p2");
    }

    // Linux device-key semantics; Windows keys are the device as-is.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn extra_tmpfs_overlay_keyed_by_device() {
        let c = counters(&[("sda", "")]);
        for device in ["tmpfs", "overlay"] {
            let key = resolve_fs_key(
                device,
                "/extra-filesystems/cache",
                false,
                "",
                &c,
                |_| None,
            );
            assert_eq!(key, device);
        }
        // folder device wins over an unmapped mapper path, like Go
        let key = resolve_fs_key(
            "/dev/mapper/luks-1234",
            "/extra-filesystems/sda__Archive",
            false,
            "",
            &c,
            |_| None,
        );
        assert_eq!(key, "sda");
    }

    #[test]
    fn zfs_dataset_usage_override() {
        let mut usage = HashMap::new();
        usage.insert("/tank".to_string(), (30u64, 70u64));
        assert_eq!(
            zfs_usage_override(&usage, "/tank"),
            Some((100, 30, 30.0))
        );
        assert_eq!(zfs_usage_override(&usage, "/other"), None);
        usage.insert("/empty".to_string(), (0, 0));
        assert_eq!(zfs_usage_override(&usage, "/empty"), Some((0, 0, 0.0)));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_fixture_resolves_to_dm() {
        let dir = tempfile::tempdir().unwrap();
        let dm = dir.path().join("dm-0");
        std::fs::write(&dm, b"").unwrap();
        let mapper = dir.path().join("mapper");
        std::fs::create_dir(&mapper).unwrap();
        std::os::unix::fs::symlink(&dm, mapper.join("ubuntu--vg-ubuntu--lv")).unwrap();
        let device = mapper.join("ubuntu--vg-ubuntu--lv");
        let c = counters(&[("dm-0", "")]);
        let key = resolve_fs_key(device.to_str().unwrap(), "/", true, "", &c, |d| {
            fs::canonicalize(d).ok().map(|p| p.display().to_string())
        });
        assert_eq!(key, "dm-0");
    }
}
