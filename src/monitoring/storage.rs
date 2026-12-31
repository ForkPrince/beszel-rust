//! ZFS and Btrfs storage pool metrics and detail payloads.

use crate::config::{get_env, proc_root, sys_root};
use crate::monitoring::run_command;
use crate::wire::{Stats, ZfsPool};
use ciborium::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const POOL_STATS_REFRESH: Duration = Duration::from_secs(60);
const DATASET_USAGE_REFRESH: Duration = Duration::from_secs(300);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const BTRFS_SUPER_MAGIC: u32 = 0x9123_683e;

#[derive(Clone, Debug, Default)]
pub struct PoolStat {
    pub display_name: String,
    pub mount_id: String,
    pub io_device: String,
    pub raw: bool,
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    pub health: String,
}

#[derive(Clone, Debug, Default)]
pub struct PoolKernelStat {
    pub name: String,
    pub health: String,
    pub nread: u64,
    pub nwrite: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PoolIoStats {
    pub nread: u64,
    pub nwrite: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Dataset {
    pub name: String,
    pub used: u64,
    pub avail: u64,
    pub mountpoint: String,
}

#[derive(Clone, Debug, Default)]
pub struct ScrubStatus {
    pub state: String,
    pub progress: String,
    pub errors: u64,
}

#[derive(Clone, Debug, Default)]
pub struct VdevStatus {
    pub name: String,
    pub state: String,
    pub read_errs: u64,
    pub write_errs: u64,
    pub checksum_errs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct PoolStatus {
    pub name: String,
    pub state: String,
    pub status: String,
    pub scrub: ScrubStatus,
    pub vdevs: Vec<VdevStatus>,
}

#[derive(Clone, Debug, Default)]
pub struct PoolDetail {
    pub display_name: String,
    pub raw: bool,
    pub name: String,
    pub health: String,
    pub status: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    pub scrub: Option<ScrubStatus>,
    pub vdevs: Vec<VdevStatus>,
    pub datasets: Vec<Dataset>,
}

#[derive(Clone, Debug)]
pub struct ZfsData {
    pub pools: Vec<PoolDetail>,
    pub complete: bool,
    pub complete_backends: Vec<String>,
}

impl Default for ZfsData {
    fn default() -> Self {
        Self {
            pools: Vec::new(),
            complete: true,
            complete_backends: Vec::new(),
        }
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}
fn uint(v: u64) -> Value {
    Value::Integer((v as i64).into())
}
fn boolv(v: bool) -> Value {
    Value::Bool(v)
}
fn map(entries: Vec<(String, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Text(k), v))
            .collect(),
    )
}

impl ScrubStatus {
    fn to_value(&self) -> Value {
        let mut e = Vec::new();
        if !self.state.is_empty() {
            e.push(("state".to_string(), text(&self.state)));
        }
        if !self.progress.is_empty() {
            e.push(("progress".to_string(), text(&self.progress)));
        }
        if self.errors != 0 {
            e.push(("errors".to_string(), uint(self.errors)));
        }
        map(e)
    }
}

impl VdevStatus {
    fn to_value(&self) -> Value {
        let mut e = vec![("name".to_string(), text(&self.name))];
        if !self.state.is_empty() {
            e.push(("state".to_string(), text(&self.state)));
        }
        if self.read_errs != 0 {
            e.push(("readErrs".to_string(), uint(self.read_errs)));
        }
        if self.write_errs != 0 {
            e.push(("writeErrs".to_string(), uint(self.write_errs)));
        }
        if self.checksum_errs != 0 {
            e.push(("checksumErrs".to_string(), uint(self.checksum_errs)));
        }
        map(e)
    }
}

impl Dataset {
    fn to_value(&self) -> Value {
        let mut e = vec![("name".to_string(), text(&self.name))];
        if self.used != 0 {
            e.push(("used".to_string(), uint(self.used)));
        }
        if self.avail != 0 {
            e.push(("avail".to_string(), uint(self.avail)));
        }
        if !self.mountpoint.is_empty() {
            e.push(("mount".to_string(), text(&self.mountpoint)));
        }
        map(e)
    }
}

impl PoolDetail {
    fn to_value(&self) -> Value {
        let mut e = Vec::new();
        if !self.display_name.is_empty() {
            e.push(("displayName".to_string(), text(&self.display_name)));
        }
        if self.raw {
            e.push(("raw".to_string(), boolv(true)));
        }
        e.push(("name".to_string(), text(&self.name)));
        if !self.health.is_empty() {
            e.push(("health".to_string(), text(&self.health)));
        }
        if !self.status.is_empty() {
            e.push(("status".to_string(), text(&self.status)));
        }
        if self.size != 0 {
            e.push(("size".to_string(), uint(self.size)));
        }
        if self.alloc != 0 {
            e.push(("alloc".to_string(), uint(self.alloc)));
        }
        if self.free != 0 {
            e.push(("free".to_string(), uint(self.free)));
        }
        if let Some(scrub) = &self.scrub {
            e.push(("scrub".to_string(), scrub.to_value()));
        }
        if !self.vdevs.is_empty() {
            e.push((
                "vdevs".to_string(),
                Value::Array(self.vdevs.iter().map(|v| v.to_value()).collect()),
            ));
        }
        if !self.datasets.is_empty() {
            e.push((
                "datasets".to_string(),
                Value::Array(self.datasets.iter().map(|d| d.to_value()).collect()),
            ));
        }
        map(e)
    }
}

impl ZfsData {
    pub fn to_value(&self) -> Value {
        let mut e = Vec::new();
        if !self.pools.is_empty() {
            e.push((
                "pools".to_string(),
                Value::Array(self.pools.iter().map(|p| p.to_value()).collect()),
            ));
        }
        if self.complete {
            e.push(("complete".to_string(), boolv(true)));
        }
        if !self.complete_backends.is_empty() {
            e.push((
                "completeBackends".to_string(),
                Value::Array(self.complete_backends.iter().map(|s| text(s)).collect()),
            ));
        }
        map(e)
    }
}

fn kstat_root(spl: &Path, lpl: &Path) -> PathBuf {
    if spl.exists() {
        return spl.to_path_buf();
    }
    if lpl.exists() {
        return lpl.to_path_buf();
    }
    spl.to_path_buf()
}

fn proc_zfs_path() -> PathBuf {
    if let Some(path) = get_env("PROC_ZFS_PATH") {
        return PathBuf::from(path);
    }
    let lpl = get_env("PROC_LPL_ZFS_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| proc_root().join("lpl/kstat/zfs"));
    kstat_root(&proc_root().join("spl/kstat/zfs"), &lpl)
}

fn dev_zfs_path() -> PathBuf {
    PathBuf::from(get_env("DEV_ZFS_PATH").unwrap_or_else(|| "/dev/zfs".into()))
}

fn check_zfs_device() -> Result<(), String> {
    match fs::metadata(dev_zfs_path()) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("zfs utilities unavailable".into())
        }
        Err(e) => Err(e.to_string()),
    }
}

pub async fn zfs_arc_size() -> Option<u64> {
    let path = proc_zfs_path().join("arcstats");
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if line.starts_with("size") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 3 {
                return fields[2].parse().ok();
            }
        }
    }
    None
}

async fn zfs_command(args: &[&str]) -> Result<String, String> {
    let name = args[0];
    let (out, err, ok) = run_command(name, &args[1..], COMMAND_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    if ok {
        Ok(out)
    } else if err.trim().is_empty() {
        Err(format!("{name}: command failed"))
    } else {
        Err(format!("{name}: {}", err.trim()))
    }
}

pub async fn zfs_pool_stats() -> Result<Vec<PoolStat>, String> {
    if let Err(e) = check_zfs_device() {
        if e == "zfs utilities unavailable" {
            return Ok(Vec::new());
        }
        return Err(e);
    }
    let out =
        match zfs_command(&["zpool", "list", "-Hp", "-o", "name,size,alloc,free,health"]).await {
            Ok(v) => v,
            Err(e) if e.contains("no pools available") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
    let mut pools = parse_zpool_list_output(&out)?;
    if pools.is_empty() {
        return Ok(pools);
    }
    apply_root_dataset_capacity(&mut pools).await;
    Ok(pools)
}

async fn apply_root_dataset_capacity(pools: &mut [PoolStat]) {
    let roots = match zfs_command(&[
        "zfs",
        "list",
        "-Hp",
        "-d",
        "0",
        "-o",
        "name,used,avail,refquota",
    ])
    .await
    {
        Ok(out) => parse_root_dataset_output(&out),
        Err(_) => HashMap::new(),
    };
    for pool in pools.iter_mut() {
        if let Some(root) = roots.get(&pool.name) {
            pool.size = root.used.saturating_add(root.avail);
            pool.alloc = root.used;
            pool.free = root.avail;
            pool.raw = false;
        } else {
            pool.raw = true;
        }
    }
}

pub fn parse_root_dataset_output(out: &str) -> HashMap<String, Dataset> {
    let mut roots = HashMap::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 4 || (fields[3] != "0" && fields[3] != "none") {
            continue;
        }
        let (Ok(used), Ok(avail)) = (fields[1].parse::<u64>(), fields[2].parse::<u64>()) else {
            continue;
        };
        roots.insert(
            fields[0].to_string(),
            Dataset {
                name: fields[0].to_string(),
                used,
                avail,
                mountpoint: String::new(),
            },
        );
    }
    roots
}

pub fn parse_zpool_list_output(out: &str) -> Result<Vec<PoolStat>, String> {
    let mut pools = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "no pools available" && pools.is_empty() {
            return Ok(Vec::new());
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 5 {
            return Err(format!("unexpected zpool list line: {line:?}"));
        }
        let size = fields[1]
            .parse::<u64>()
            .map_err(|e| format!("parsing size for pool {:?}: {e}", fields[0]))?;
        let alloc = fields[2]
            .parse::<u64>()
            .map_err(|e| format!("parsing alloc for pool {:?}: {e}", fields[0]))?;
        let free = fields[3]
            .parse::<u64>()
            .map_err(|e| format!("parsing free for pool {:?}: {e}", fields[0]))?;
        pools.push(PoolStat {
            name: fields[0].to_string(),
            size,
            alloc,
            free,
            health: fields[4].to_string(),
            ..Default::default()
        });
    }
    Ok(pools)
}

pub async fn zfs_datasets() -> Result<Vec<Dataset>, String> {
    check_zfs_device()?;
    let out = zfs_command(&["zfs", "list", "-Hp", "-o", "name,used,avail,mountpoint"]).await?;
    parse_zfs_list_output(&out)
}

pub fn parse_zfs_list_output(out: &str) -> Result<Vec<Dataset>, String> {
    let mut datasets = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(4, '\t').collect();
        if fields.len() < 4 {
            return Err(format!("unexpected zfs list line: {line:?}"));
        }
        let used = fields[1]
            .parse::<u64>()
            .map_err(|e| format!("parsing used for dataset {:?}: {e}", fields[0]))?;
        let avail = fields[2]
            .parse::<u64>()
            .map_err(|e| format!("parsing avail for dataset {:?}: {e}", fields[0]))?;
        datasets.push(Dataset {
            name: fields[0].to_string(),
            used,
            avail,
            mountpoint: fields[3].to_string(),
        });
    }
    Ok(datasets)
}

pub async fn zfs_pool_kernel_stats() -> Result<Vec<PoolKernelStat>, String> {
    let proc = proc_zfs_path();
    // Locate pool directories from state/io/iostats/objset-* entries.
    let mut pool_dirs = std::collections::BTreeSet::new();
    let Ok(entries) = fs::read_dir(&proc) else {
        return Err("zfs utilities unavailable".into());
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let dir = entry.path();
        let has_any = ["state", "io", "iostats"]
            .iter()
            .any(|f| dir.join(f).exists())
            || fs::read_dir(&dir)
                .map(|rd| {
                    rd.flatten()
                        .any(|e| e.file_name().to_string_lossy().starts_with("objset-"))
                })
                .unwrap_or(false);
        if has_any {
            pool_dirs.insert(dir);
        }
    }
    if pool_dirs.is_empty() {
        return Err("zfs utilities unavailable".into());
    }
    let mut pools = Vec::new();
    for pool_dir in pool_dirs {
        let Some(name) = pool_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let (nread, nwrite) = match read_pool_counters(&pool_dir) {
            Ok(v) => v,
            Err(e) if e.contains("not found") || e.contains("No such file") => continue,
            Err(e) => return Err(e),
        };
        let state = fs::read_to_string(pool_dir.join("state")).unwrap_or_default();
        pools.push(PoolKernelStat {
            name: name.to_string(),
            health: state.trim().to_uppercase(),
            nread,
            nwrite,
        });
    }
    if pools.is_empty() {
        return Err("zfs utilities unavailable".into());
    }
    Ok(pools)
}

#[derive(Debug)]
enum PoolCounterError {
    NotFound,
    NoCounters,
    Other(String),
}

impl std::fmt::Display for PoolCounterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::NoCounters => write!(f, "no pool I/O counters"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

fn read_pool_counters(pool_dir: &Path) -> Result<(u64, u64), String> {
    match read_pool_iostats(&pool_dir.join("iostats")) {
        Ok(v) => return Ok(v),
        Err(PoolCounterError::NotFound) | Err(PoolCounterError::NoCounters) => {}
        Err(PoolCounterError::Other(e)) => return Err(e),
    }
    match read_pool_io(&pool_dir.join("io")) {
        Ok(v) => Ok(v),
        Err(PoolCounterError::NotFound) => read_pool_objsets(pool_dir),
        Err(PoolCounterError::NoCounters) | Err(PoolCounterError::Other(_)) => {
            read_pool_io(&pool_dir.join("io")).map_err(|e| e.to_string())
        }
    }
}

fn parse_u64_err(s: &str, context: &str) -> Result<u64, PoolCounterError> {
    s.parse::<u64>()
        .map_err(|e| PoolCounterError::Other(format!("{context}: {e}")))
}

fn read_pool_iostats(path: &Path) -> Result<(u64, u64), PoolCounterError> {
    let content = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolCounterError::NotFound
        } else {
            PoolCounterError::Other(e.to_string())
        }
    })?;
    let (mut arc_read, mut direct_read, mut arc_write, mut direct_write) = (0u64, 0u64, 0u64, 0u64);
    let mut found: u8 = 0;
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let (target, bit): (&mut u64, u8) = match fields[0] {
            "arc_read_bytes" => (&mut arc_read, 1),
            "direct_read_bytes" => (&mut direct_read, 2),
            "arc_write_bytes" => (&mut arc_write, 4),
            "direct_write_bytes" => (&mut direct_write, 8),
            _ => continue,
        };
        *target = parse_u64_err(
            fields[2],
            &format!("parsing {} in {}", fields[0], path.display()),
        )?;
        found |= bit;
    }
    if found == 0 {
        return Err(PoolCounterError::NoCounters);
    }
    if found != 0x0f {
        return Err(PoolCounterError::Other(format!(
            "incomplete pool I/O counters in {}",
            path.display()
        )));
    }
    Ok((arc_read + direct_read, arc_write + direct_write))
}

fn read_pool_io(path: &Path) -> Result<(u64, u64), PoolCounterError> {
    let content = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolCounterError::NotFound
        } else {
            PoolCounterError::Other(e.to_string())
        }
    })?;
    let lines: Vec<&str> = content.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "nread" {
            if i + 1 >= lines.len() {
                break;
            }
            let values: Vec<&str> = lines[i + 1].split_whitespace().collect();
            if values.len() < 2 {
                break;
            }
            let nread = parse_u64_err(values[0], &format!("parsing nread in {}", path.display()))?;
            let nwrite = parse_u64_err(
                values[1],
                &format!("parsing nwritten in {}", path.display()),
            )?;
            return Ok((nread, nwrite));
        }
    }
    Err(PoolCounterError::Other(format!(
        "I/O counters not found in {}",
        path.display()
    )))
}

fn read_pool_objsets(pool_dir: &Path) -> Result<(u64, u64), String> {
    let mut paths = Vec::new();
    if let Ok(rd) = fs::read_dir(pool_dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("objset-") {
                paths.push(e.path());
            }
        }
    }
    if paths.is_empty() {
        return Err(format!(
            "dataset I/O counters not found in {}",
            pool_dir.display()
        ));
    }
    let mut total_read = 0u64;
    let mut total_write = 0u64;
    let mut count = 0;
    for path in paths {
        match read_objset_io(&path) {
            Ok((r, w)) => {
                total_read += r;
                total_write += w;
                count += 1;
            }
            Err(PoolCounterError::NotFound) => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    if count == 0 {
        return Err(format!(
            "dataset I/O counters not found in {}",
            pool_dir.display()
        ));
    }
    Ok((total_read, total_write))
}

fn read_objset_io(path: &Path) -> Result<(u64, u64), PoolCounterError> {
    let content = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PoolCounterError::NotFound
        } else {
            PoolCounterError::Other(e.to_string())
        }
    })?;
    let mut nread = 0u64;
    let mut nwrite = 0u64;
    let (mut found_r, mut found_w) = (false, false);
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        match fields[0] {
            "nread" => {
                nread = parse_u64_err(fields[2], &format!("parsing nread in {}", path.display()))?;
                found_r = true;
            }
            "nwritten" => {
                nwrite = parse_u64_err(
                    fields[2],
                    &format!("parsing nwritten in {}", path.display()),
                )?;
                found_w = true;
            }
            _ => {}
        }
    }
    if !found_r || !found_w {
        return Err(PoolCounterError::Other(format!(
            "incomplete I/O counters in {}",
            path.display()
        )));
    }
    Ok((nread, nwrite))
}

pub async fn zfs_pool_statuses() -> Result<Vec<PoolStatus>, String> {
    let out = zfs_command(&["zpool", "status"]).await?;
    parse_zpool_status_output(&out)
}

fn scan_progress(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'%' {
            continue;
        }
        let mut j = i;
        while j > 0 && bytes[j - 1].is_ascii_digit() {
            j -= 1;
        }
        let frac_start = j;
        if j == i || j == 0 || bytes[j - 1] != b'.' {
            continue;
        }
        j -= 1;
        let int_end = j;
        while j > 0 && bytes[j - 1].is_ascii_digit() {
            j -= 1;
        }
        if j == int_end || frac_start == i {
            continue;
        }
        let rest = text[i + 1..].trim_start();
        if rest.len() < text[i + 1..].len() && rest.starts_with("done") {
            return Some(&text[j..i]);
        }
    }
    None
}

fn scan_errors(text: &str) -> Option<u64> {
    let mut rest = text;
    while let Some(pos) = rest.find("with") {
        let after = &rest[pos + 4..];
        let trimmed = after.trim_start();
        if trimmed.len() < after.len() {
            let digits: usize = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits > 0 {
                let tail = &trimmed[digits..];
                let tail_trimmed = tail.trim_start();
                if tail_trimmed.len() < tail.len() && tail_trimmed.starts_with("errors") {
                    return trimmed[..digits].parse().ok();
                }
            }
        }
        rest = &rest[pos + 4..];
    }
    None
}

pub fn parse_zpool_status_output(out: &str) -> Result<Vec<PoolStatus>, String> {
    let mut pools: Vec<PoolStatus> = Vec::new();
    let mut in_config = false;
    let mut in_status = false;
    let mut scan_continuation = false;
    for line in out.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pool:") {
            pools.push(PoolStatus {
                name: rest.trim().to_string(),
                ..Default::default()
            });
            in_config = false;
            in_status = false;
            scan_continuation = false;
            continue;
        }
        let Some(current) = pools.last_mut() else {
            continue;
        };
        if let Some(rest) = trimmed.strip_prefix("state:") {
            current.state = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("status:") {
            current.status = rest.split_whitespace().collect::<Vec<_>>().join(" ");
            in_status = true;
        } else if trimmed.starts_with("action:") || trimmed.starts_with("see:") {
            in_status = false;
        } else if let Some(rest) = trimmed.strip_prefix("scan:") {
            let mut scrub = ScrubStatus::default();
            let line_text = format!("scan:{rest}");
            if line_text.contains("in progress") {
                scrub.state = "SCANNING".into();
            } else if line_text.contains("canceled") {
                scrub.state = "CANCELED".into();
            } else if line_text.contains("repaired") || line_text.contains("resilvered") {
                scrub.state = "FINISHED".into();
            } else {
                scrub.state = "NONE".into();
            }
            if let Some(progress) = scan_progress(&line_text) {
                scrub.progress = format!("{progress}%");
            }
            if let Some(errors) = scan_errors(&line_text) {
                scrub.errors = errors;
            }
            current.scrub = scrub;
            scan_continuation = true;
            in_status = false;
        } else if trimmed == "config:" {
            in_config = true;
            in_status = false;
            scan_continuation = false;
        } else if in_status
            && !trimmed.is_empty()
            && (line.starts_with(' ') || line.starts_with('\t'))
        {
            let extra = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            current.status = format!("{} {extra}", current.status.trim());
            current.status = current.status.trim().to_string();
        } else if in_status {
            in_status = false;
        } else if scan_continuation {
            if let Some(progress) = scan_progress(trimmed) {
                current.scrub.progress = format!("{progress}%");
                scan_continuation = false;
            } else if !line.starts_with('\t') {
                scan_continuation = false;
            }
        } else if in_config && (line.is_empty() || line.starts_with(' ') || line.starts_with('\t'))
        {
            if !trimmed.is_empty() && !trimmed.starts_with("NAME") {
                if let Some(vdev) = parse_vdev_line(trimmed, &current.name) {
                    current.vdevs.push(vdev);
                }
            }
        } else if in_config {
            in_config = false;
        }
    }
    Ok(pools)
}

fn parse_vdev_line(line: &str, pool_name: &str) -> Option<VdevStatus> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 || fields[0] == pool_name {
        return None;
    }
    Some(VdevStatus {
        name: fields[0].to_string(),
        state: fields[1].to_string(),
        read_errs: fields[2].parse().ok()?,
        write_errs: fields[3].parse().ok()?,
        checksum_errs: fields[4].parse().ok()?,
    })
}

// ---------------------------------------------------------------------------
// Btrfs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct BtrfsDevice {
    pub name: String,
    pub state: String,
    pub read_errs: u64,
    pub write_errs: u64,
    pub corruption_errs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct BtrfsFilesystem {
    pub uuid: String,
    pub mount_id: String,
    pub io_device: String,
    pub name: String,
    pub size: u64,
    pub raw: bool,
    pub alloc: u64,
    pub health: String,
    pub nread: u64,
    pub nwrite: u64,
    pub devices: Vec<BtrfsDevice>,
    pub scrub: ScrubStatus,
}

fn sysfs_btrfs_path() -> PathBuf {
    get_env("SYSFS_BTRFS_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| sys_root().join("fs/btrfs"))
}
fn scrub_status_dir() -> PathBuf {
    PathBuf::from(get_env("BTRFS_SCRUB_STATUS_DIR").unwrap_or_else(|| "/var/lib/btrfs".into()))
}

fn read_btrfs_scrub(path: &Path, raw_used: u64) -> ScrubStatus {
    let content = fs::read_to_string(path).unwrap_or_default();
    let Some((header, records)) = content.split_once('\n') else {
        return ScrubStatus::default();
    };
    if header != "scrub status:1" || records.is_empty() {
        return ScrubStatus::default();
    }
    let mut finished = true;
    let mut canceled = false;
    let mut errors = 0u64;
    let mut scrubbed = 0u64;
    for line in records.lines() {
        let Some((_, stats)) = line.trim().split_once('|') else {
            finished = false;
            continue;
        };
        let mut done = false;
        for field in stats.split('|') {
            let Some((key, value)) = field.split_once(':') else {
                continue;
            };
            let value = value.trim().parse::<u64>().unwrap_or(0);
            match key {
                "read_errors" | "csum_errors" | "verify_errors" | "super_errors" => {
                    errors = errors.saturating_add(value);
                }
                "data_bytes_scrubbed" | "tree_bytes_scrubbed" => {
                    scrubbed = scrubbed.saturating_add(value);
                }
                "canceled" => canceled = canceled || value > 0,
                "finished" => done = value > 0,
                _ => {}
            }
        }
        finished = finished && done;
    }
    if canceled {
        return ScrubStatus {
            state: "CANCELED".into(),
            progress: String::new(),
            errors,
        };
    }
    if finished {
        return ScrubStatus {
            state: "FINISHED".into(),
            progress: String::new(),
            errors,
        };
    }
    let stale = fs::metadata(path)
        .and_then(|meta| meta.modified())
        .map(|modified| {
            modified
                .elapsed()
                .map(|age| age > std::time::Duration::from_secs(60))
                .unwrap_or(false)
        })
        .unwrap_or(true);
    if stale {
        return ScrubStatus::default();
    }
    let progress = if raw_used > 0 {
        format!(
            "{:.2}%",
            (100.0 * scrubbed as f64 / raw_used as f64).min(100.0)
        )
    } else {
        String::new()
    };
    ScrubStatus {
        state: "SCANNING".into(),
        progress,
        errors,
    }
}

fn mounts_path() -> PathBuf {
    get_env("PROC_MOUNTS_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| proc_root().join("self/mounts"))
}
fn mountinfo_path() -> PathBuf {
    get_env("PROC_MOUNTINFO_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| proc_root().join("self/mountinfo"))
}

fn unescape_mount_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[repr(C)]
struct FsInfoArgs {
    max_id: u64,
    num_devices: u64,
    fsid: [u8; 16],
    reserved: [u8; 992],
}

#[repr(C)]
struct DevInfoArgs {
    devid: u64,
    uuid: [u8; 16],
    bytes_used: u64,
    total_bytes: u64,
    reserved: [u8; 3032],
    path: [u8; 1024],
}

fn btrfs_fs_info(path: &str) -> Option<FsInfoArgs> {
    if cfg!(not(target_os = "linux")) {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
    if path.is_empty() {
        return None;
    }
    let c_path = std::ffi::CString::new(path).ok()?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut args = FsInfoArgs {
        max_id: 0,
        num_devices: 0,
        fsid: [0; 16],
        reserved: [0; 992],
    };
    // BTRFS_IOC_FS_INFO = _IOR(0x94, 31, 1024)
    let request = 0x8400_941fu64 as libc::Ioctl;
    let rc = unsafe { libc::ioctl(fd, request, &mut args as *mut FsInfoArgs) };
    unsafe { libc::close(fd) };
    if rc == 0 {
        Some(args)
    } else {
        None
    }
    }
    #[cfg(not(target_os = "linux"))]
    None
}

fn btrfs_dev_info(path: &str, devid: u64) -> Result<(u64, bool), std::io::Error> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, devid);
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "btrfs is not supported on this platform",
        ));
    }
    #[cfg(target_os = "linux")]
    {
    if path.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no accessible mountpoint",
        ));
    }
    let c_path = std::ffi::CString::new(path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut args = DevInfoArgs {
        devid,
        uuid: [0; 16],
        bytes_used: 0,
        total_bytes: 0,
        reserved: [0; 3032],
        path: [0; 1024],
    };
    // BTRFS_IOC_DEV_INFO = _IOWR(0x94, 30, 4096)
    let request = 0xd000_941eu64 as libc::Ioctl;
    let rc = unsafe { libc::ioctl(fd, request, &mut args as *mut DevInfoArgs) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(err);
    }
    let end = args
        .path
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(args.path.len());
    let name = &args.path[..end];
    let missing = name.is_empty() || name.starts_with(b"<missing");
    Ok((args.total_bytes, missing))
    }
}

fn format_btrfs_uuid(id: [u8; 16]) -> String {
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(&id[0..4]),
        hex(&id[4..6]),
        hex(&id[6..8]),
        hex(&id[8..10]),
        hex(&id[10..16])
    )
}

pub fn btrfs_mount_id(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let Some(info) = btrfs_fs_info(path) else {
        return String::new();
    };
    format_btrfs_uuid(info.fsid)
}

fn statfs_usage(path: &str) -> Result<(u64, u64), std::io::Error> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "btrfs is not supported on this platform",
        ));
    }
    #[cfg(target_os = "linux")]
    {
    if path.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no accessible mountpoint",
        ));
    }
    let c_path = std::ffi::CString::new(path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if stat.f_type as u32 != BTRFS_SUPER_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "mountpoint is not Btrfs",
        ));
    }
    let block_size = stat.f_bsize as u64;
    let blocks = stat.f_blocks as u64;
    let bfree = stat.f_bfree as u64;
    let bavail = stat.f_bavail as u64;
    let used = blocks.saturating_sub(blocks.min(bfree)) * block_size;
    let avail = blocks.min(bavail) * block_size;
    Ok((used, avail))
    }
}

fn read_trim(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .to_string()
}
fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn mountpoints_by_device() -> HashMap<String, String> {
    let mut mounts = mountpoints_by_uuid(&fs::read_to_string(mountinfo_path()).unwrap_or_default());
    let mounts_content = fs::read_to_string(mounts_path()).unwrap_or_default();
    for line in mounts_content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[2] != "btrfs" {
            continue;
        }
        let mut device = fields[0].to_string();
        if let Ok(resolved) = fs::canonicalize(&device) {
            device = resolved.display().to_string();
        }
        let base = Path::new(&device)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        mounts
            .entry(base)
            .or_insert_with(|| unescape_mount_path(fields[1]));
    }
    mounts
}

fn mountpoints_by_uuid(mountinfo: &str) -> HashMap<String, String> {
    let mut mounts = HashMap::new();
    let mut resolved = std::collections::HashSet::new();
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = before.split_whitespace().collect();
        let fs: Vec<&str> = after.split_whitespace().collect();
        if fields.len() < 6 || fs.len() < 3 || fs[0] != "btrfs" {
            continue;
        }
        let key = fields[2].to_string();
        if resolved.contains(&key) {
            continue;
        }
        let path = unescape_mount_path(fields[4]);
        let uuid = btrfs_mount_id(&path);
        if uuid.is_empty() {
            continue;
        }
        resolved.insert(key);
        mounts.entry(format!("uuid:{uuid}")).or_insert(path);
    }
    mounts
}

pub fn btrfs_filesystems() -> Result<Vec<BtrfsFilesystem>, String> {
    let root = sysfs_btrfs_path();
    let entries = match fs::read_dir(&root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mounts = mountpoints_by_device();
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        if entry.file_name() == "features" {
            continue;
        }
        let dir = entry.path();
        let fs = read_btrfs_filesystem(&dir, &mounts)
            .map_err(|e| format!("btrfs {}: {e}", entry.file_name().to_string_lossy()))?;
        out.push(fs);
    }
    Ok(out)
}

fn read_btrfs_filesystem(
    dir: &Path,
    mounts: &HashMap<String, String>,
) -> Result<BtrfsFilesystem, String> {
    let uuid = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let mut fsys = BtrfsFilesystem {
        uuid,
        name: read_trim(&dir.join("label")),
        health: "UNKNOWN".into(),
        ..Default::default()
    };
    for kind in ["data", "metadata", "system"] {
        if let Some(v) = read_u64_file(&dir.join("allocation").join(kind).join("disk_used")) {
            fsys.alloc = fsys.alloc.saturating_add(v);
        }
    }
    let devices_dir = dir.join("devices");
    let devices_entries = fs::read_dir(&devices_dir)
        .ok()
        .map(|rd| rd.flatten().collect::<Vec<_>>());
    let attached: i32 = devices_entries
        .as_ref()
        .map(|v| v.len() as i32)
        .unwrap_or(-1);
    let mut mountpoint = mounts
        .get(&format!("uuid:{}", fsys.uuid))
        .cloned()
        .unwrap_or_default();
    if fsys.name.is_empty() {
        fsys.name = mountpoint.clone();
    }
    let mut backing_size = 0u64;
    if let Some(entries) = &devices_entries {
        for dev in entries {
            let dev_name = dev.file_name().to_string_lossy().to_string();
            if mountpoint.is_empty() {
                if let Some(m) = mounts.get(&dev_name) {
                    mountpoint = m.clone();
                }
            }
            if fsys.name.is_empty() {
                fsys.name = mountpoint.clone();
            }
            let dev_dir = dev.path();
            if let Some(size) = read_u64_file(&dev_dir.join("size")) {
                backing_size = backing_size.saturating_add(size.saturating_mul(512));
            }
            let stat_content = read_trim(&dev_dir.join("stat"));
            let stat: Vec<&str> = stat_content.split_whitespace().collect();
            if stat.len() >= 7 {
                fsys.nread = fsys
                    .nread
                    .saturating_add(stat[2].parse::<u64>().unwrap_or(0).saturating_mul(512));
                fsys.nwrite = fsys
                    .nwrite
                    .saturating_add(stat[6].parse::<u64>().unwrap_or(0).saturating_mul(512));
            }
        }
    }
    let devinfo_dir = dir.join("devinfo");
    let devinfo_entries = fs::read_dir(&devinfo_dir)
        .ok()
        .map(|rd| rd.flatten().collect::<Vec<_>>());
    let mut capacity_available = devinfo_entries
        .as_ref()
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let mut health_known = capacity_available;
    if let Some(entries) = &devinfo_entries {
        for devid in entries {
            let dev_dir = devid.path();
            let replace_target = read_u64_file(&dev_dir.join("replace_target")).unwrap_or(0);
            if replace_target != 1 {
                let parsed = devid
                    .file_name()
                    .to_string_lossy()
                    .parse::<u64>()
                    .map_err(|e| e.to_string())?;
                match btrfs_dev_info(&mountpoint, parsed) {
                    Ok((size, _)) => fsys.size = fsys.size.saturating_add(size),
                    Err(_) => capacity_available = false,
                }
            }
            let mut dev = BtrfsDevice {
                name: format!("devid {}", devid.file_name().to_string_lossy()),
                state: "ONLINE".into(),
                ..Default::default()
            };
            let missing = read_trim(&dev_dir.join("missing"));
            if missing != "0" && missing != "1" {
                health_known = false;
                dev.state = "UNKNOWN".into();
            }
            if missing == "1" {
                dev.state = "MISSING".into();
                fsys.health = "DEGRADED".into();
            }
            for line in fs::read_to_string(dev_dir.join("error_stats"))
                .unwrap_or_default()
                .lines()
            {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() == 2 {
                    let value = fields[1].parse::<u64>().unwrap_or(0);
                    match fields[0] {
                        "read_errs" => dev.read_errs = value,
                        "write_errs" => dev.write_errs = value,
                        "corruption_errs" => dev.corruption_errs = value,
                        _ => {}
                    }
                }
            }
            fsys.devices.push(dev);
        }
    }
    if devinfo_entries.is_none() || !devinfo_dir.exists() {
        let (cap, health) = read_btrfs_devices_ioctl(&mut fsys, &mountpoint, attached);
        capacity_available = cap;
        health_known = health;
    }
    if !capacity_available {
        fsys.size = backing_size;
    }
    if fsys.health != "DEGRADED" && health_known {
        fsys.health = "ONLINE".into();
    }
    fsys.mount_id = btrfs_mount_id(&mountpoint);
    if let Some(entries) = &devices_entries {
        if entries.len() == 1 && fsys.devices.len() == 1 && fsys.health == "ONLINE" {
            fsys.io_device = entries[0].file_name().to_string_lossy().to_string();
        }
    }
    let raw_alloc = fsys.alloc;
    fsys.raw = true;
    if let Ok((used, available)) = statfs_usage(&mountpoint) {
        fsys.size = used.saturating_add(available);
        fsys.alloc = used;
        fsys.raw = false;
    }
    if fsys.name.is_empty() {
        fsys.name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
    }
    fsys.scrub = read_btrfs_scrub(
        &scrub_status_dir().join(format!("scrub.status.{}", fsys.uuid)),
        raw_alloc,
    );
    Ok(fsys)
}

fn read_btrfs_devices_ioctl(
    fsys: &mut BtrfsFilesystem,
    mountpoint: &str,
    attached: i32,
) -> (bool, bool) {
    let Some(info) = btrfs_fs_info(mountpoint) else {
        return (false, false);
    };
    if info.num_devices == 0 {
        return (false, false);
    }
    let mut members = Vec::new();
    let mut size = 0u64;
    let mut probed = 0u64;
    let mut missing = 0u64;
    for devid in 1..=info.max_id {
        if probed >= info.num_devices {
            break;
        }
        let dev_result = btrfs_dev_info(mountpoint, devid);
        let (total, is_missing) = match dev_result {
            Ok(v) => v,
            Err(e) if e.raw_os_error() == Some(19) => continue,
            Err(_) => return (false, false),
        };
        probed += 1;
        size = size.saturating_add(total);
        let mut member = BtrfsDevice {
            name: format!("devid {devid}"),
            state: "ONLINE".into(),
            ..Default::default()
        };
        if is_missing {
            member.state = "MISSING".into();
            missing += 1;
            fsys.health = "DEGRADED".into();
        }
        members.push(member);
    }
    if probed != info.num_devices {
        return (false, false);
    }
    if attached >= 0 && (attached as u64) + missing < info.num_devices {
        fsys.health = "DEGRADED".into();
        for member in &mut members {
            if member.state == "ONLINE" {
                member.state = "UNKNOWN".into();
            }
        }
    }
    fsys.devices = members;
    fsys.size = fsys.size.saturating_add(size);
    (true, true)
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum BackendKind {
    Zfs,
    Btrfs,
}

#[derive(Debug)]
struct KernelSample {
    nread: u64,
    nwrite: u64,
    at: Instant,
}

#[derive(Default)]
struct BackendState {
    pool_data: Vec<PoolStat>,
    last_pool_stats: Option<Instant>,
    dataset_usage: HashMap<String, (u64, u64)>,
    last_dataset_usage: Option<Instant>,
    kernel_samples: HashMap<String, KernelSample>,
    detail: Option<ZfsData>,
    last_detail: Option<Instant>,
    detail_failed: bool,
}

const BACKEND_NAMES: [&str; 2] = ["zfs", "btrfs"];

pub struct StoragePoolManager {
    zfs: BackendState,
    btrfs: BackendState,
    pub detail_interval: Duration,
}

impl Default for StoragePoolManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StoragePoolManager {
    pub fn new() -> Self {
        let mut detail_interval = Duration::from_secs(3600);
        if let Some(value) = get_env("ZFS_INTERVAL") {
            if let Some(d) = crate::config::parse_duration(&value) {
                if !d.is_zero() {
                    detail_interval = d;
                }
            }
        }
        Self {
            zfs: BackendState::default(),
            btrfs: BackendState::default(),
            detail_interval,
        }
    }

    fn state_mut(&mut self, kind: &BackendKind) -> &mut BackendState {
        match kind {
            BackendKind::Zfs => &mut self.zfs,
            BackendKind::Btrfs => &mut self.btrfs,
        }
    }

    async fn collect_backend_pools(&self, kind: &BackendKind) -> Result<Vec<PoolStat>, String> {
        match kind {
            BackendKind::Zfs => zfs_pool_stats().await,
            BackendKind::Btrfs => {
                let filesystems = btrfs_filesystems()?;
                Ok(filesystems
                    .into_iter()
                    .map(|f| PoolStat {
                        mount_id: f.mount_id,
                        io_device: f.io_device,
                        raw: f.raw,
                        display_name: f.name,
                        name: format!("b:{}", f.uuid),
                        size: f.size,
                        alloc: f.alloc,
                        free: f.size.saturating_sub(f.alloc.min(f.size)),
                        health: f.health,
                    })
                    .collect())
            }
        }
    }

    async fn collect_backend_datasets(&self, kind: &BackendKind) -> Result<Vec<Dataset>, String> {
        match kind {
            BackendKind::Zfs => zfs_datasets().await,
            BackendKind::Btrfs => Ok(Vec::new()),
        }
    }

    async fn collect_backend_kernel(
        &self,
        kind: &BackendKind,
    ) -> Result<Vec<PoolKernelStat>, String> {
        match kind {
            BackendKind::Zfs => zfs_pool_kernel_stats().await,
            BackendKind::Btrfs => {
                let filesystems = btrfs_filesystems()?;
                Ok(filesystems
                    .into_iter()
                    .map(|f| PoolKernelStat {
                        name: format!("b:{}", f.uuid),
                        health: f.health,
                        nread: f.nread,
                        nwrite: f.nwrite,
                    })
                    .collect())
            }
        }
    }

    async fn collect_backend_statuses(
        &self,
        kind: &BackendKind,
    ) -> Result<Vec<PoolStatus>, String> {
        match kind {
            BackendKind::Zfs => zfs_pool_statuses().await,
            BackendKind::Btrfs => {
                let filesystems = btrfs_filesystems()?;
                Ok(filesystems
                    .into_iter()
                    .map(|f| PoolStatus {
                        name: format!("b:{}", f.uuid),
                        state: f.health.clone(),
                        scrub: if f.scrub.state.is_empty() {
                            ScrubStatus {
                                state: "NONE".into(),
                                ..Default::default()
                            }
                        } else {
                            f.scrub.clone()
                        },
                        vdevs: f
                            .devices
                            .into_iter()
                            .map(|d| VdevStatus {
                                name: d.name,
                                state: d.state,
                                read_errs: d.read_errs,
                                write_errs: d.write_errs,
                                checksum_errs: d.corruption_errs,
                            })
                            .collect(),
                        ..Default::default()
                    })
                    .collect())
            }
        }
    }

    async fn backend_pool_stats(&mut self, kind: BackendKind) -> Vec<PoolStat> {
        let stale = {
            let state = self.state_mut(&kind);
            state
                .last_pool_stats
                .map(|t| t.elapsed() >= POOL_STATS_REFRESH)
                .unwrap_or(true)
        };
        if !stale {
            return self.state_mut(&kind).pool_data.clone();
        }
        let result = self.collect_backend_pools(&kind).await;
        let state = self.state_mut(&kind);
        if let Ok(pools) = result {
            state.pool_data = pools;
        }
        state.last_pool_stats = Some(Instant::now());
        state.pool_data.clone()
    }

    async fn backend_kernel_stats(
        &mut self,
        kind: BackendKind,
        pools_present: bool,
    ) -> (
        HashMap<String, PoolKernelStat>,
        HashMap<String, PoolIoStats>,
    ) {
        let state = self.state_mut(&kind);
        if !pools_present {
            state.kernel_samples.clear();
            return (HashMap::new(), HashMap::new());
        }
        let Ok(stats) = self.collect_backend_kernel(&kind).await else {
            return (HashMap::new(), HashMap::new());
        };
        let now = Instant::now();
        let state = self.state_mut(&kind);
        let mut by_name = HashMap::new();
        let mut rates = HashMap::new();
        let mut next = HashMap::new();
        for stat in stats {
            if let Some(prev) = state.kernel_samples.get(&stat.name) {
                if now > prev.at && stat.nread >= prev.nread && stat.nwrite >= prev.nwrite {
                    let secs = now.duration_since(prev.at).as_secs_f64();
                    if secs > 0.0 {
                        rates.insert(
                            stat.name.clone(),
                            PoolIoStats {
                                nread: ((stat.nread - prev.nread) as f64 / secs) as u64,
                                nwrite: ((stat.nwrite - prev.nwrite) as f64 / secs) as u64,
                            },
                        );
                    }
                }
            }
            next.insert(
                stat.name.clone(),
                KernelSample {
                    nread: stat.nread,
                    nwrite: stat.nwrite,
                    at: now,
                },
            );
            by_name.insert(stat.name.clone(), stat);
        }
        state.kernel_samples = next;
        (by_name, rates)
    }

    pub async fn update(&mut self, stats: &mut Stats) {
        stats.zfs_pools = BTreeMap::new();
        let kinds = [BackendKind::Zfs, BackendKind::Btrfs];
        for kind in kinds {
            let pools = self.backend_pool_stats(kind.clone()).await;
            if pools.is_empty() {
                let state = self.state_mut(&kind);
                state.kernel_samples.clear();
                continue;
            }
            let (kernel, rates) = self.backend_kernel_stats(kind.clone(), true).await;
            for pool in pools {
                let mut item = ZfsPool {
                    display_name: pool.display_name.clone(),
                    raw: pool.raw,
                    total: pool.size as f64 / (1024.0 * 1024.0 * 1024.0),
                    used: pool.alloc as f64 / (1024.0 * 1024.0 * 1024.0),
                    health: pool.health.clone(),
                    ..Default::default()
                };
                if let Some(k) = kernel.get(&pool.name) {
                    if !k.health.is_empty() {
                        item.health = k.health.clone();
                    }
                }
                if let Some(io) = rates.get(&pool.name) {
                    item.read_bytes = io.nread;
                    item.write_bytes = io.nwrite;
                }
                stats.zfs_pools.insert(pool.name, item);
            }
        }
    }

    pub async fn dataset_usage(&mut self) -> HashMap<String, (u64, u64)> {
        let stale = self
            .zfs
            .last_dataset_usage
            .map(|t| t.elapsed() >= DATASET_USAGE_REFRESH)
            .unwrap_or(true);
        if stale {
            let result = self.collect_backend_datasets(&BackendKind::Zfs).await;
            if let Ok(datasets) = result {
                let mut usage = HashMap::new();
                for ds in datasets {
                    if !ds.mountpoint.is_empty() && ds.mountpoint != "-" {
                        usage.insert(ds.mountpoint, (ds.used, ds.avail));
                    }
                }
                self.zfs.dataset_usage = usage;
            }
            self.zfs.last_dataset_usage = Some(Instant::now());
        }
        self.zfs.dataset_usage.clone()
    }

    pub async fn zfs_mountpoints(&mut self) -> std::collections::HashSet<String> {
        self.dataset_usage().await.into_keys().collect()
    }

    pub async fn get_detail(&mut self, force: bool) -> ZfsData {
        let interval = self.detail_interval;
        let mut data = ZfsData::default();
        let kinds = [BackendKind::Zfs, BackendKind::Btrfs];
        for kind in kinds {
            let name = match kind {
                BackendKind::Zfs => "zfs",
                BackendKind::Btrfs => "btrfs",
            };
            let snapshot = self.backend_detail(kind, force, interval).await;
            data.pools.extend(snapshot.pools);
            if snapshot.complete {
                data.complete_backends.push(name.to_string());
            } else {
                data.complete = false;
            }
        }
        data
    }

    async fn backend_detail(
        &mut self,
        kind: BackendKind,
        force: bool,
        interval: Duration,
    ) -> ZfsData {
        let needs = {
            let state = self.state_mut(&kind);
            force
                || state.detail_failed
                || state.detail.is_none()
                || state
                    .last_detail
                    .map(|t| t.elapsed() >= interval)
                    .unwrap_or(true)
        };
        if needs {
            let previous = self.state_mut(&kind).detail.clone();
            let collected = self.collect_detail(&kind, previous.as_ref()).await;
            let state = self.state_mut(&kind);
            match collected {
                Ok(data) => {
                    state.detail_failed = false;
                    state.detail = Some(data);
                    state.last_detail = Some(Instant::now());
                }
                Err(_) => {
                    state.detail_failed = true;
                    if state.detail.is_none() {
                        return ZfsData {
                            pools: Vec::new(),
                            complete: false,
                            complete_backends: Vec::new(),
                        };
                    }
                    return ZfsData {
                        pools: state
                            .detail
                            .as_ref()
                            .map(|d| d.pools.clone())
                            .unwrap_or_default(),
                        complete: false,
                        complete_backends: Vec::new(),
                    };
                }
            }
        }
        self.state_mut(&kind).detail.clone().unwrap_or(ZfsData {
            pools: Vec::new(),
            complete: false,
            complete_backends: Vec::new(),
        })
    }

    async fn collect_detail(
        &self,
        kind: &BackendKind,
        previous: Option<&ZfsData>,
    ) -> Result<ZfsData, String> {
        let pools = self.collect_backend_pools(kind).await?;
        if pools.is_empty() {
            return Ok(ZfsData {
                pools: Vec::new(),
                complete: true,
                complete_backends: Vec::new(),
            });
        }
        let statuses = self.collect_backend_statuses(kind).await;
        let datasets = self.collect_backend_datasets(kind).await;
        let status_by_pool: HashMap<String, PoolStatus> = match &statuses {
            Ok(v) => v.iter().cloned().map(|s| (s.name.clone(), s)).collect(),
            Err(_) => HashMap::new(),
        };
        let previous_by_pool: HashMap<String, PoolDetail> = previous
            .map(|p| {
                p.pools
                    .iter()
                    .cloned()
                    .map(|pool| (pool.name.clone(), pool))
                    .collect()
            })
            .unwrap_or_default();
        let mut details = Vec::with_capacity(pools.len());
        for p in pools {
            let mut detail = PoolDetail {
                display_name: p.display_name.clone(),
                raw: p.raw,
                name: p.name.clone(),
                health: p.health.clone(),
                size: p.size,
                alloc: p.alloc,
                free: p.free,
                ..Default::default()
            };
            if let Some(st) = status_by_pool.get(&p.name).filter(|_| statuses.is_ok()) {
                detail.status = st.status.clone();
                if !st.scrub.state.is_empty() && st.scrub.state != "NONE" {
                    detail.scrub = Some(st.scrub.clone());
                }
                detail.vdevs = st.vdevs.clone();
            } else if let Some(cached) = previous_by_pool.get(&p.name) {
                detail.status = cached.status.clone();
                detail.scrub = cached.scrub.clone();
                detail.vdevs = cached.vdevs.clone();
            }
            if let Ok(ds_list) = &datasets {
                let mut found = false;
                for ds in ds_list {
                    if pool_of_dataset(&ds.name) == p.name {
                        found = true;
                        detail.datasets.push(ds.clone());
                    }
                }
                if !found {
                    if let Some(cached) = previous_by_pool.get(&p.name) {
                        detail.datasets = cached.datasets.clone();
                    }
                }
            } else if let Some(cached) = previous_by_pool.get(&p.name) {
                detail.datasets = cached.datasets.clone();
            }
            details.push(detail);
        }
        Ok(ZfsData {
            pools: details,
            complete: true,
            complete_backends: Vec::new(),
        })
    }

    /// Mark charts duplicated by a tracked filesystem. `filesystems` maps the
    /// filesystem kernel device key to its mountpoint.
    pub fn mark_duplicate_charts(
        &self,
        stats: &mut Stats,
        filesystems: &[(String, String)],
        mount_id: impl Fn(&str) -> String,
    ) {
        let mut identities: HashMap<String, String> = HashMap::new();
        for (device, mountpoint) in filesystems {
            identities.insert(device.clone(), mount_id(mountpoint));
        }
        for (kind, state) in [
            (BackendKind::Zfs, &self.zfs),
            (BackendKind::Btrfs, &self.btrfs),
        ] {
            let _ = kind;
            for pool in &state.pool_data {
                if pool.mount_id.is_empty() {
                    continue;
                }
                let Some(sample) = stats.zfs_pools.get_mut(&pool.name) else {
                    continue;
                };
                for (device, identity) in &identities {
                    if identity != &pool.mount_id {
                        continue;
                    }
                    sample.hide_usage = !pool.raw;
                    if !pool.io_device.is_empty() && &pool.io_device == device {
                        sample.hide_io = true;
                    }
                }
            }
        }
    }
}

pub fn pool_of_dataset(name: &str) -> String {
    match name.find('/') {
        Some(i) => name[..i].to_string(),
        None => name.to_string(),
    }
}

#[allow(dead_code)]
fn _backends() -> [&'static str; 2] {
    BACKEND_NAMES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zpool_list_parser() {
        let out = "tank\t150\t60\t90\tONLINE\n";
        let pools = parse_zpool_list_output(out).unwrap();
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0].name, "tank");
        assert_eq!(pools[0].size, 150);
        assert_eq!(pools[0].health, "ONLINE");
        assert!(parse_zpool_list_output("no pools available")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn root_dataset_parser_skips_refquota() {
        let out = "tank\t40\t60\t0\nother\t1\t2\t100\n";
        let roots = parse_root_dataset_output(out);
        assert_eq!(roots.len(), 1);
        assert_eq!(roots["tank"].used, 40);
        assert_eq!(roots["tank"].avail, 60);
    }

    #[test]
    fn zfs_list_parser_preserves_spaces() {
        let out = "tank\t50\t50\t/mnt/my pool\n";
        let datasets = parse_zfs_list_output(out).unwrap();
        assert_eq!(datasets[0].mountpoint, "/mnt/my pool");
    }

    #[test]
    fn zpool_status_parser() {
        let out = "  pool: tank\n state: ONLINE\nstatus: One or more devices has experienced errors.\nconfig:\n\n\tNAME        STATE     READ WRITE CKSUM\n\ttank        ONLINE       0     0     0\n\t  mirror-0  ONLINE       0     0     0\n\t    sda     ONLINE       1     2     3\n\terrors: No known data errors\n";
        let pools = parse_zpool_status_output(out).unwrap();
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0].name, "tank");
        assert!(pools[0].status.contains("One or more"));
        assert_eq!(pools[0].vdevs.len(), 2);
        assert_eq!(pools[0].vdevs[1].read_errs, 1);
    }

    #[test]
    fn zpool_scrub_progress_on_later_line() {
        let out = "  pool: tank\n state: ONLINE\n  scan: scrub in progress since Wed Dec 30 00:00:00 2026\n\t1.00G scanned at 100M/s, 2.00G issued at 100M/s, 4.00G total\n\t0B repaired, 16.91% done, 00:00:04 to go\nconfig:\n\n\tNAME STATE READ WRITE CKSUM\n\ttank ONLINE 0 0 0\n";
        let pools = parse_zpool_status_output(out).unwrap();
        assert_eq!(pools[0].scrub.state, "SCANNING");
        assert_eq!(pools[0].scrub.progress, "16.91%");
    }

    #[test]
    fn kstat_root_falls_back_to_lpl() {
        let dir = tempfile::tempdir().unwrap();
        let spl = dir.path().join("spl");
        let lpl = dir.path().join("lpl");
        std::fs::create_dir_all(&lpl).unwrap();
        assert_eq!(kstat_root(&spl, &lpl), lpl);
        std::fs::create_dir_all(&spl).unwrap();
        assert_eq!(kstat_root(&spl, &lpl), spl);
    }

    #[test]
    fn btrfs_uuid_is_full_16_bytes() {
        let id: [u8; 16] = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        assert_eq!(
            format_btrfs_uuid(id),
            "12345678-9abc-def0-1122-334455667788"
        );
    }

    #[test]
    fn duplicate_charts_match_root_and_custom_named() {
        let mut manager = StoragePoolManager::new();
        manager.btrfs.pool_data = vec![PoolStat {
            display_name: String::new(),
            mount_id: "uuid-1".to_string(),
            io_device: "sda2".to_string(),
            raw: false,
            name: "b:uuid-1".to_string(),
            size: 0,
            alloc: 0,
            free: 0,
            health: String::new(),
        }];
        let mut stats = Stats::default();
        stats
            .zfs_pools
            .insert("b:uuid-1".to_string(), Default::default());
        // root filesystem (device key, not display name) duplicates the pool
        let filesystems = vec![("sda2".to_string(), "/".to_string())];
        manager.mark_duplicate_charts(&mut stats, &filesystems, |_| "uuid-1".to_string());
        assert!(stats.zfs_pools["b:uuid-1"].hide_usage);
        assert!(stats.zfs_pools["b:uuid-1"].hide_io);
    }

    #[test]
    fn btrfs_scrub_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scrub.status.test");
        let record = |devid: u32, read: u64, csum: u64, sup: u64, canceled: u64, finished: u64| {
            format!("uuid:{devid}|data_bytes_scrubbed:4096|tree_bytes_scrubbed:1024|read_errors:{read}|csum_errors:{csum}|verify_errors:1|super_errors:{sup}|canceled:{canceled}|finished:{finished}\n")
        };
        assert_eq!(read_btrfs_scrub(&path, 0).state, "");
        std::fs::write(
            &path,
            format!(
                "scrub status:1\n{}{}",
                record(1, 0, 0, 0, 0, 1),
                record(2, 2, 3, 1, 0, 1)
            ),
        )
        .unwrap();
        let scrub = read_btrfs_scrub(&path, 20480);
        assert_eq!(scrub.state, "FINISHED");
        assert_eq!(scrub.errors, 8);
        std::fs::write(
            &path,
            format!(
                "scrub status:1\n{}{}",
                record(1, 0, 0, 0, 0, 1),
                record(2, 0, 0, 0, 1, 0)
            ),
        )
        .unwrap();
        assert_eq!(read_btrfs_scrub(&path, 20480).state, "CANCELED");
        std::fs::write(
            &path,
            format!(
                "scrub status:1\n{}{}",
                record(1, 0, 0, 0, 0, 1),
                record(2, 0, 0, 0, 0, 0)
            ),
        )
        .unwrap();
        let scrub = read_btrfs_scrub(&path, 20480);
        assert_eq!(scrub.state, "SCANNING");
        assert_eq!(scrub.progress, "50.00%");
        assert_eq!(read_btrfs_scrub(&path, 4096).progress, "100.00%");
        assert_eq!(read_btrfs_scrub(&path, 0).progress, "");
        std::fs::write(
            &path,
            format!("scrub status:2\n{}", record(1, 0, 0, 0, 0, 1)),
        )
        .unwrap();
        assert_eq!(read_btrfs_scrub(&path, 20480).state, "");
    }

    #[test]
    fn detail_encoding_uses_json_field_names() {
        let data = ZfsData {
            pools: vec![PoolDetail {
                name: "p".into(),
                display_name: "d".into(),
                ..Default::default()
            }],
            complete: true,
            complete_backends: vec!["zfs".into()],
        };
        let value = data.to_value();
        let bytes = crate::wire::encode_value(&value).unwrap();
        let decoded = crate::wire::decode_value(&bytes).unwrap();
        let entries = crate::wire::value_as_map(&decoded).unwrap();
        assert!(entries
            .iter()
            .any(|(k, _)| k == &Value::Text("complete".into())));
        assert!(entries
            .iter()
            .any(|(k, _)| k == &Value::Text("pools".into())));
        assert!(entries
            .iter()
            .any(|(k, _)| k == &Value::Text("completeBackends".into())));
    }
}
