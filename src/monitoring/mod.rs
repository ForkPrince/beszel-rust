//! Host metric collectors for Linux.

#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod cpu;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod disk;
#[cfg(target_os = "linux")]
pub mod dbus;
pub mod docker;
pub mod gpu;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod memory;
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub mod monitors;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod network;
pub mod packages;
#[cfg(any(target_os = "windows", target_os = "macos"))]
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub mod platform;
pub mod proxmox;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod sensors;
pub mod smart;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod storage;
#[cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports, unused_variables))]
pub mod system;
pub mod systemd;
#[cfg(target_os = "linux")]
pub mod wifi_linux;

use std::time::Duration;

/// Run a command with a timeout, returning captured output and success status.
/// kill_on_drop ensures a timed-out child (e.g. smartctl hung on a dying
/// disk) is killed instead of orphaned, matching Go's CommandContext.
pub async fn run_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(String, String, bool), std::io::Error> {
    let (stdout, stderr, code) = run_command_with_status(program, args, timeout).await?;
    Ok((stdout, stderr, code == Some(0)))
}

/// Like run_command, but returns the exit code: smartctl reports device
/// problems (including standby) through its exit-status bitmask while
/// still printing JSON, so callers need the code, not just success.
pub async fn run_command_with_status(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(String, String, Option<i32>), std::io::Error> {
    use tokio::process::Command;
    let child = Command::new(program)
        .kill_on_drop(true)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output();
    match tokio::time::timeout(timeout, child).await {
        Ok(Ok(output)) => Ok((
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
            output.status.code(),
        )),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "command timed out",
        )),
    }
}

/// Basic glob matcher supporting `*` and `?`, matching Go's `path.Match` usage
/// for sensor/NIC filters.
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    fn go(p: &[char], v: &[char]) -> bool {
        if p.is_empty() {
            return v.is_empty();
        }
        match p[0] {
            '*' => {
                if go(&p[1..], v) {
                    return true;
                }
                !v.is_empty() && go(p, &v[1..])
            }
            '?' => !v.is_empty() && go(&p[1..], &v[1..]),
            c => !v.is_empty() && v[0] == c && go(&p[1..], &v[1..]),
        }
    }
    go(&p, &v)
}

/// Comma-separated include/exclude filter used by `SENSORS`, `FAN_SENSORS`, and
/// `NICS`. Leading `-` makes it a blacklist; `*` and `?` wildcards work.
#[derive(Clone, Debug, Default)]
pub struct NameFilter {
    entries: Vec<String>,
    is_blacklist: bool,
    has_wildcards: bool,
    empty_allows: bool,
}

impl NameFilter {
    pub fn parse(raw: &str) -> Self {
        let mut value = raw;
        let mut filter = Self {
            empty_allows: true,
            ..Default::default()
        };
        if let Some(rest) = value.strip_prefix('-') {
            filter.is_blacklist = true;
            value = rest;
        }
        for item in value.split(',') {
            let item = item.trim();
            if !item.is_empty() {
                if item.contains('*') || item.contains('?') {
                    filter.has_wildcards = true;
                }
                filter.entries.push(item.to_string());
            }
        }
        filter
    }

    /// NIC filter semantics: an empty whitelist selects no NICs, while an
    /// empty blacklist selects all NICs.
    pub fn parse_nic(raw: &str) -> Self {
        let mut filter = Self::parse(raw);
        filter.empty_allows = filter.is_blacklist;
        filter
    }

    pub fn is_blacklist_mode(&self) -> bool {
        self.is_blacklist
    }

    pub fn allows(&self, name: &str) -> bool {
        if self.entries.is_empty() {
            return self.empty_allows;
        }
        if self.entries.iter().any(|e| e == name) {
            return !self.is_blacklist;
        }
        if !self.has_wildcards {
            return self.is_blacklist;
        }
        for pattern in &self.entries {
            if (pattern.contains('*') || pattern.contains('?')) && wildcard_match(pattern, name) {
                return !self.is_blacklist;
            }
        }
        self.is_blacklist
    }
}
