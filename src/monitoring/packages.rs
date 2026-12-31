//! Pending package update checks for supported Linux package managers.

use crate::config::{get_env, parse_duration};
use crate::monitoring::run_command;
use crate::wire::{PackageUpdate, PackageUpdates};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(3600);
const CHECK_TIMEOUT: Duration = Duration::from_secs(300);
const PACMAN_SYNC_INTERVAL: Duration = Duration::from_secs(12 * 3600);
const XBPS_SYNC_INTERVAL: Duration = Duration::from_secs(12 * 3600);

#[derive(Clone, Debug, Default)]
pub struct PackageUpdatesResult {
    pub counts: Vec<u16>,
    pub packages: Vec<PackageUpdate>,
    pub security_known: bool,
}

#[derive(Debug, Default)]
struct State {
    running: bool,
    checked_at: Option<Instant>,
    checked_unix: i64,
    result: PackageUpdatesResult,
}

#[derive(Clone)]
pub struct PackageUpdatesManager {
    state: Arc<Mutex<State>>,
    name: String,
    interval: Duration,
    data_dir: String,
    last_pacman_sync: Arc<Mutex<Option<Instant>>>,
    last_xbps_sync: Arc<Mutex<(Option<Instant>, Vec<PackageUpdate>)>>,
}

impl PackageUpdatesManager {
    pub fn new(data_dir: &str) -> Option<Self> {
        if cfg!(not(target_os = "linux")) || running_in_container() {
            return None;
        }
        let interval = package_updates_interval()?;
        let name = detect_package_manager(data_dir)?;
        Some(Self {
            state: Arc::new(Mutex::new(State::default())),
            name: name.to_string(),
            interval,
            data_dir: data_dir.to_string(),
            last_pacman_sync: Arc::new(Mutex::new(None)),
            last_xbps_sync: Arc::new(Mutex::new((None, Vec::new()))),
        })
    }

    pub fn manager_name(&self) -> &str {
        &self.name
    }

    /// Return cached counts and kick off a background check when stale.
    pub async fn get_counts(&self) -> Vec<u16> {
        let should_refresh = {
            let mut state = self.state.lock().await;
            let stale = state
                .checked_at
                .map(|t| t.elapsed() >= self.interval)
                .unwrap_or(true);
            if !state.running && stale {
                state.running = true;
                true
            } else {
                false
            }
        };
        if should_refresh {
            let this = self.clone();
            tokio::spawn(async move {
                let timeout = tokio::time::timeout(CHECK_TIMEOUT, this.run_check());
                let result = match timeout.await {
                    Ok(r) => r,
                    Err(_) => Err("package update check timed out".to_string()),
                };
                let mut state = this.state.lock().await;
                state.result = result.unwrap_or_default();
                state.checked_at = Some(Instant::now());
                state.checked_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                state.running = false;
            });
        }
        self.state.lock().await.result.counts.clone()
    }

    /// Per-package details from the last completed check. Never starts a check.
    pub async fn list(&self) -> PackageUpdates {
        let state = self.state.lock().await;
        PackageUpdates {
            manager: self.name.clone(),
            checked_at: if state.checked_at.is_some() {
                state.checked_unix
            } else {
                0
            },
            security_known: state.result.security_known,
            packages: state.result.packages.clone(),
        }
    }

    async fn run_check(&self) -> Result<PackageUpdatesResult, String> {
        match self.name.as_str() {
            "apt" => check_apt().await,
            "dnf" => check_dnf(&self.data_dir).await,
            "zypper" => check_zypper(&self.data_dir).await,
            "pacman" => check_pacman(&self.data_dir, &self.last_pacman_sync).await,
            "apk" => check_apk().await,
            "xbps" => check_xbps(&self.last_xbps_sync).await,
            _ => Err("unsupported package manager".to_string()),
        }
    }
}

pub fn running_in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

pub fn package_updates_interval() -> Option<Duration> {
    let Some(value) = get_env("PACKAGE_UPDATES_INTERVAL") else {
        return Some(DEFAULT_INTERVAL);
    };
    match parse_duration(&value) {
        Some(d) if d.is_zero() => None,
        Some(d) => Some(d),
        None => Some(DEFAULT_INTERVAL),
    }
}

fn command_exists(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let p = dir.join(name);
        p.is_file()
    })
}

fn detect_package_manager(data_dir: &str) -> Option<&'static str> {
    if command_exists("apt-get") && command_succeeds_sync("dpkg-query", &["-W", "apt"]) {
        return Some("apt");
    }
    if command_exists("dnf") {
        return Some("dnf");
    }
    if command_exists("zypper") {
        return Some("zypper");
    }
    if command_exists("checkupdates") {
        return Some("pacman");
    }
    if command_exists("apk") {
        return Some("apk");
    }
    if command_exists("xbps-install") {
        return Some("xbps");
    }
    let _ = data_dir;
    None
}

fn command_succeeds_sync(name: &str, args: &[&str]) -> bool {
    std::process::Command::new(name)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn run_pkg_command(
    env: &[(&str, String)],
    ok_codes: &[i32],
    name: &str,
    args: &[&str],
) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(name);
    cmd.kill_on_drop(true);
    cmd.args(args).env("LC_ALL", "C");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = cmd.spawn().map_err(|e| format!("{name}: {e}"))?;
    let output = tokio::time::timeout(CHECK_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("{name}: timed out"))?
        .map_err(|e| format!("{name}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if output.status.success() {
        return Ok(stdout);
    }
    if let Some(code) = output.status.code() {
        if ok_codes.contains(&code) {
            return Ok(stdout);
        }
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    if stderr.is_empty() {
        Err(format!("{name}: exit status {:?}", output.status.code()))
    } else {
        Err(format!("{name}: {:?}: {stderr}", output.status.code()))
    }
}

fn count_security(packages: &[PackageUpdate]) -> u16 {
    packages.iter().filter(|p| p.security && !p.phased).count() as u16
}

fn count_installable(packages: &[PackageUpdate]) -> u16 {
    packages.iter().filter(|p| !p.phased).count() as u16
}

fn apt_counts(packages: &[PackageUpdate]) -> Vec<u16> {
    let mut counts = vec![count_installable(packages), count_security(packages)];
    let phased = packages.len() as u16 - counts[0];
    if phased > 0 {
        counts.push(phased);
    }
    counts
}

async fn check_apt() -> Result<PackageUpdatesResult, String> {
    let out = run_pkg_command(&[], &[], "apt-get", &["-s", "-V", "dist-upgrade"]).await?;
    let packages = parse_apt_simulate(&out);
    Ok(PackageUpdatesResult {
        counts: apt_counts(&packages),
        packages,
        security_known: true,
    })
}

async fn check_dnf(data_dir: &str) -> Result<PackageUpdatesResult, String> {
    let mut env: Vec<(&str, String)> = Vec::new();
    let mut user_cache = PathBuf::new();
    if !data_dir.is_empty() {
        let cache_home = Path::new(data_dir).join("cache");
        env.push((
            "XDG_STATE_HOME",
            Path::new(data_dir).join("state").display().to_string(),
        ));
        env.push(("XDG_CACHE_HOME", cache_home.display().to_string()));
        user_cache = cache_home.join("libdnf5");
    }
    if !user_cache.as_os_str().is_empty() {
        let _ = std::fs::remove_dir_all(&user_cache);
    }
    let mut dnf_args: Vec<&str> = vec!["-q", "-C"];
    let mut check_args = dnf_args.clone();
    check_args.push("check-update");
    let out = match run_pkg_command(&env, &[100], "dnf", &check_args).await {
        Ok(out) => out,
        Err(err) => {
            dnf_args.push("--setopt=skip_if_unavailable=True");
            let mut retry_args = dnf_args.clone();
            retry_args.push("check-update");
            match run_pkg_command(&env, &[100], "dnf", &retry_args).await {
                Ok(out)
                    if !parse_dnf_check_update(&out).is_empty()
                        || dnf_has_available_packages(&env, &dnf_args).await =>
                {
                    log::warn!(
                        "dnf skipped repos it could not load; their updates are not counted err={err}"
                    );
                    out
                }
                _ => return Err(err),
            }
        }
    };
    let mut packages = parse_dnf_check_update(&out);
    if !packages.is_empty() {
        let mut args: Vec<String> = vec!["-q".into(), "--qf".into(), RPM_QUERY_FORMAT.into()];
        for pkg in &packages {
            args.push(pkg.name.clone());
        }
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        if let Ok(rpm_out) = run_pkg_command(&[], &[], "rpm", &arg_refs).await {
            let installed = parse_rpm_installed(&rpm_out);
            for pkg in &mut packages {
                if let Some(v) = installed.get(&pkg.name) {
                    pkg.current = v.clone();
                }
            }
        }
    }
    let mut security_known = false;
    let mut security_args = dnf_args.clone();
    security_args.extend(["check-update", "--security"]);
    if let Ok(sec_out) = run_pkg_command(&env, &[100], "dnf", &security_args).await {
        let security: std::collections::HashSet<String> = parse_dnf_check_update(&sec_out)
            .into_iter()
            .map(|p| p.name)
            .collect();
        for pkg in &mut packages {
            pkg.security = security.contains(&pkg.name);
        }
        security_known = true;
    }
    for pkg in &mut packages {
        pkg.name = trim_rpm_arch(&pkg.name);
    }
    let mut counts = vec![packages.len() as u16];
    if security_known {
        counts.push(count_security(&packages));
    }
    Ok(PackageUpdatesResult {
        counts,
        packages,
        security_known,
    })
}

async fn dnf_has_available_packages(env: &[(&str, String)], dnf_args: &[&str]) -> bool {
    let mut args = dnf_args.to_vec();
    args.extend(["repoquery", "--available"]);
    run_pkg_command(env, &[], "dnf", &args)
        .await
        .map(|out| !out.trim().is_empty())
        .unwrap_or(false)
}

async fn check_zypper(data_dir: &str) -> Result<PackageUpdatesResult, String> {
    let solv = if data_dir.is_empty() {
        None
    } else {
        Some(Path::new(data_dir).join("zypp-solv").display().to_string())
    };
    let mut base: Vec<&str> = vec!["--no-refresh", "-q"];
    if let Some(ref s) = solv {
        base.push("--solv-cache-dir");
        base.push(s);
    }
    let mut args = base.clone();
    args.push("list-updates");
    let out = run_pkg_command(&[], &[], "zypper", &args).await?;
    let packages = parse_zypper_list_updates(&out);
    let mut counts = vec![packages.len() as u16];
    let mut patch_args = base.clone();
    patch_args.extend(["list-patches", "--category", "security"]);
    if let Ok(patch_out) = run_pkg_command(&[], &[], "zypper", &patch_args).await {
        counts.push(parse_zypper_table(&patch_out));
    }
    Ok(PackageUpdatesResult {
        counts,
        packages,
        security_known: false,
    })
}

async fn check_pacman(
    data_dir: &str,
    last_sync: &Arc<Mutex<Option<Instant>>>,
) -> Result<PackageUpdatesResult, String> {
    let mut env: Vec<(&str, String)> = Vec::new();
    let mut sync_dir: Option<PathBuf> = None;
    if !data_dir.is_empty() {
        let db_path = Path::new(data_dir).join("checkup-db");
        env.push(("CHECKUPDATES_DB", db_path.display().to_string()));
        sync_dir = Some(db_path.join("sync"));
    }
    let should_sync = {
        let last = last_sync.lock().await;
        let time_due = last
            .map(|t| t.elapsed() >= PACMAN_SYNC_INTERVAL)
            .unwrap_or(true);
        time_due || sync_dir.as_ref().map(|p| !p.exists()).unwrap_or(false)
    };
    let args: Vec<&str> = if should_sync { vec![] } else { vec!["-n"] };
    let out = run_pkg_command(&env, &[2], "checkupdates", &args).await?;
    if should_sync {
        *last_sync.lock().await = Some(Instant::now());
    }
    let packages = parse_pacman_check_updates(&out);
    Ok(PackageUpdatesResult {
        counts: vec![packages.len() as u16],
        packages,
        security_known: false,
    })
}

async fn check_apk() -> Result<PackageUpdatesResult, String> {
    let out = run_pkg_command(&[], &[], "apk", &["--no-network", "-u", "list"]).await?;
    let packages = parse_apk_upgradable(&out);
    Ok(PackageUpdatesResult {
        counts: vec![packages.len() as u16],
        packages,
        security_known: false,
    })
}

async fn check_xbps(
    state: &Arc<Mutex<(Option<Instant>, Vec<PackageUpdate>)>>,
) -> Result<PackageUpdatesResult, String> {
    let should_sync = {
        let guard = state.lock().await;
        guard
            .0
            .map(|t| t.elapsed() >= XBPS_SYNC_INTERVAL)
            .unwrap_or(true)
    };
    let installed_out = run_pkg_command(&[], &[], "xbps-query", &["-l"]).await?;
    let installed = parse_xbps_installed(&installed_out);
    let mut guard = state.lock().await;
    if should_sync {
        let out = run_pkg_command(&[], &[], "xbps-install", &["-Mun"]).await?;
        let mut updates = parse_xbps_simulate(&out);
        for pkg in &mut updates {
            if let Some(v) = installed.get(&pkg.name) {
                pkg.current = v.clone();
            }
        }
        guard.0 = Some(Instant::now());
        guard.1 = updates;
    }
    let packages: Vec<PackageUpdate> = guard
        .1
        .iter()
        .filter(|pkg| installed.get(&pkg.name) == Some(&pkg.current))
        .cloned()
        .collect();
    Ok(PackageUpdatesResult {
        counts: vec![packages.len() as u16],
        packages,
        security_known: false,
    })
}

pub fn parse_apt_simulate(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    let mut deferred: Vec<PackageUpdate> = Vec::new();
    let mut in_deferred = false;
    for line in out.lines() {
        if in_deferred {
            if !line.starts_with(' ') {
                in_deferred = false;
            } else {
                deferred.extend(parse_apt_deferred_line(line));
                continue;
            }
        }
        if line.starts_with("The following upgrades have been deferred due to phasing:") {
            in_deferred = true;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4
            || fields[0] != "Inst"
            || !fields[2].starts_with('[')
            || !fields[3].starts_with('(')
        {
            continue;
        }
        let security = match (line.find('('), line.find(')')) {
            (Some(start), Some(end)) if end > start => line[start..end].contains("-security"),
            _ => false,
        };
        packages.push(PackageUpdate {
            name: fields[1].to_string(),
            current: fields[2].trim_matches(|c| c == '[' || c == ']').to_string(),
            available: fields[3].trim_start_matches('(').to_string(),
            security,
            phased: false,
        });
    }
    for d in deferred {
        if let Some(pkg) = packages.iter_mut().find(|pkg| pkg.name == d.name) {
            pkg.phased = true;
        } else {
            packages.push(d);
        }
    }
    packages
}

fn parse_apt_deferred_line(line: &str) -> Vec<PackageUpdate> {
    let trimmed = line.trim();
    if let Some((name, versions)) = trimmed.split_once(" (") {
        let versions = versions.strip_suffix(')').unwrap_or(versions);
        if let Some((current, available)) = versions.split_once(" => ") {
            return vec![PackageUpdate {
                name: name.to_string(),
                current: current.to_string(),
                available: available.to_string(),
                security: false,
                phased: true,
            }];
        }
    }
    trimmed
        .split_whitespace()
        .map(|name| PackageUpdate {
            name: name.to_string(),
            current: String::new(),
            available: String::new(),
            security: false,
            phased: true,
        })
        .collect()
}

pub fn parse_dnf_check_update(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    let mut wrapped_name = String::new();
    for line in out.lines() {
        if line.starts_with("Obsoleting") {
            break;
        }
        let mut fields: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
        if !wrapped_name.is_empty() && fields.len() == 2 {
            fields = vec![wrapped_name.clone(), fields[0].clone(), fields[1].clone()];
        }
        wrapped_name.clear();
        if fields.len() == 3 && fields[0].contains('.') {
            packages.push(PackageUpdate {
                name: fields[0].clone(),
                current: String::new(),
                available: fields[1].clone(),
                security: false,
                phased: false,
            });
        } else if fields.len() == 1 && fields[0].contains('.') && !line.starts_with(' ') {
            wrapped_name = fields[0].clone();
        }
    }
    packages
}

const RPM_QUERY_FORMAT: &str = "%{NAME}.%{ARCH} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n";

pub fn parse_rpm_installed(out: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 2 {
            map.insert(fields[0].to_string(), fields[1].to_string());
        }
    }
    map
}

pub fn trim_rpm_arch(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 => name[..i].to_string(),
        _ => name.to_string(),
    }
}

pub fn parse_zypper_table(out: &str) -> u16 {
    let mut count = 0u16;
    let mut in_table = false;
    for line in out.lines() {
        if !in_table {
            if line.starts_with("--") && line.contains("-+-") {
                in_table = true;
            }
        } else if line.contains('|') {
            count = count.saturating_add(1);
        } else {
            return count;
        }
    }
    count
}

pub fn parse_zypper_list_updates(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    let mut name_col: Option<usize> = None;
    let mut current_col: Option<usize> = None;
    let mut available_col: Option<usize> = None;
    let mut header: Vec<String> = Vec::new();
    let mut in_table = false;
    for line in out.lines() {
        if !in_table && line.starts_with("--") && line.contains("-+-") {
            for (i, col) in header.iter().enumerate() {
                match col.trim() {
                    "Name" => name_col = Some(i),
                    "Current Version" => current_col = Some(i),
                    "Available Version" => available_col = Some(i),
                    _ => {}
                }
            }
            if name_col.is_none() || available_col.is_none() {
                return Vec::new();
            }
            in_table = true;
        } else if !in_table {
            header = line.split('|').map(|s| s.to_string()).collect();
        } else if line.contains('|') {
            let cols: Vec<&str> = line.split('|').collect();
            if cols.len() != header.len() {
                continue;
            }
            let name = cols[name_col.unwrap()].trim().to_string();
            let available = cols[available_col.unwrap()].trim().to_string();
            let current = current_col
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            packages.push(PackageUpdate {
                name,
                current,
                available,
                security: false,
                phased: false,
            });
        } else {
            return packages;
        }
    }
    packages
}

pub fn parse_pacman_check_updates(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[2] == "->" {
            packages.push(PackageUpdate {
                name: fields[0].to_string(),
                current: fields[1].to_string(),
                available: fields[3].to_string(),
                security: false,
                phased: false,
            });
        }
    }
    packages
}

pub fn parse_apk_upgradable(out: &str) -> Vec<PackageUpdate> {
    const MARKER: &str = "[upgradable from:";
    let mut packages = Vec::new();
    for line in out.lines() {
        let Some(i) = line.find(MARKER) else { continue };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let (name, available) = split_apk_name_version(fields[0]);
        let current_raw = line[i + MARKER.len()..].trim().trim_end_matches(']');
        let (_, current) = split_apk_name_version(current_raw.trim());
        packages.push(PackageUpdate {
            name: name.to_string(),
            current: current.to_string(),
            available: available.to_string(),
            security: false,
            phased: false,
        });
    }
    packages
}

pub fn split_apk_name_version(s: &str) -> (&str, &str) {
    let Some(rel) = s.rfind('-') else {
        return (s, "");
    };
    if rel == 0 || !s[rel + 1..].starts_with('r') {
        return (s, "");
    }
    let Some(ver) = s[..rel].rfind('-') else {
        return (s, "");
    };
    if ver == 0 {
        return (s, "");
    }
    (&s[..ver], &s[ver + 1..])
}

pub fn parse_xbps_simulate(out: &str) -> Vec<PackageUpdate> {
    let mut packages = Vec::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields[1] != "update" {
            continue;
        }
        let (name, ver) = parse_xbps_name_version(fields[0]);
        packages.push(PackageUpdate {
            name: name.to_string(),
            current: String::new(),
            available: ver.to_string(),
            security: false,
            phased: false,
        });
    }
    packages
}

pub fn parse_xbps_installed(out: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let (name, ver) = parse_xbps_name_version(fields[1]);
        map.insert(name.to_string(), ver.to_string());
    }
    map
}

pub fn parse_xbps_name_version(s: &str) -> (&str, &str) {
    match s.rfind('-') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    }
}

// Keep the helper import used in all builds.
#[allow(dead_code)]
async fn _unused() {
    let _ = run_command("true", &[], Duration::from_secs(1)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_simulation_parser() {
        let out = "Inst libc6 [2.35-0ubuntu3.4] (2.35-0ubuntu3.15 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [arm64])\nInst newpkg (1.0 Ubuntu:22.04/jammy [amd64])\n";
        let pkgs = parse_apt_simulate(out);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "libc6");
        assert_eq!(pkgs[0].current, "2.35-0ubuntu3.4");
        assert_eq!(pkgs[0].available, "2.35-0ubuntu3.15");
        assert!(pkgs[0].security);
    }

    #[test]
    fn apt_phased_packages_excluded_from_counts() {
        let out = "The following upgrades have been deferred due to phasing:\n  held (1.0 => 2.0)\n  plain-held\nInst libc6 [2.35] (2.36 Ubuntu:22.04/jammy-security [arm64])\nInst held [1.0] (2.0 Ubuntu:22.04/jammy-security [arm64])\n";
        let pkgs = parse_apt_simulate(out);
        assert_eq!(pkgs.len(), 3);
        assert_eq!(apt_counts(&pkgs), vec![1, 1, 2]);
        let held = pkgs.iter().find(|p| p.name == "held").unwrap();
        assert!(held.phased);
        assert_eq!(held.current, "1.0");
        assert_eq!(held.available, "2.0");
        let plain = pkgs.iter().find(|p| p.name == "plain-held").unwrap();
        assert!(plain.phased);
        assert_eq!(plain.available, "");
    }

    #[test]
    fn dnf_parser_handles_wrapped_names() {
        let out = "foo.x86_64 2.0 fedora\nvery-long-package-name.x86_64\n 3.0 updates\nObsoleting Packages\nbar.x86_64 1.0 fedora\n";
        let pkgs = parse_dnf_check_update(out);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[1].name, "very-long-package-name.x86_64");
        assert_eq!(pkgs[1].available, "3.0");
    }

    #[test]
    fn pacman_apk_xbps_parsers() {
        let pac = parse_pacman_check_updates("linux 6.1 -> 6.2\n");
        assert_eq!(pac[0].name, "linux");
        let apk = parse_apk_upgradable(
            "musl-1.2.5-r3 aarch64 {musl} (MIT) [upgradable from: musl-1.2.5-r0]\n",
        );
        assert_eq!(apk[0].name, "musl");
        assert_eq!(apk[0].current, "1.2.5-r0");
        assert_eq!(apk[0].available, "1.2.5-r3");
        let xbps = parse_xbps_simulate("libgbm-26.2.4_1 update x86_64 repo 1 2\n");
        assert_eq!(xbps[0].name, "libgbm");
        assert_eq!(xbps[0].available, "26.2.4_1");
    }

    #[test]
    fn zypper_table_parser() {
        let table = "S | Name | Current | Available\n--+------+---------+----------\n  | foo  | 1       | 2\n  | bar  | 1       | 3\n\n";
        assert_eq!(parse_zypper_table(table), 2);
        let list = "S | Name | Current Version | Available Version\n--+------+-----------------+------------------\n  | foo  | 1.0             | 2.0\n";
        let pkgs = parse_zypper_list_updates(list);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "foo");
        assert_eq!(pkgs[0].current, "1.0");
        assert_eq!(pkgs[0].available, "2.0");
    }
}
