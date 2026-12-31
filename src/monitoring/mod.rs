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

/// Glob matcher with Go `path.Match` semantics: `*` (no `/`), `?`,
/// `[...]` character classes with ranges and `^` negation, and `\`
/// escapes. A malformed pattern matches nothing, like Go ignoring
/// the ErrBadPattern.
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    fn class(p: &[char], c: char) -> Option<(bool, usize)> {
        // p starts after '['; returns (matched, chars consumed incl ']')
        let mut i = 0;
        let negated = p.first() == Some(&'^');
        if negated {
            i += 1;
        }
        let mut matched = false;
        let mut first = true;
        loop {
            match p.get(i) {
                None => return None,
                Some(']') if !first => return Some((matched != negated, i + 1)),
                _ => {}
            }
            first = false;
            let lo = if p[i] == '\\' {
                i += 1;
                *p.get(i)?
            } else {
                p[i]
            };
            i += 1;
            if p.get(i) == Some(&'-') && p.get(i + 1).is_some_and(|c| *c != ']') {
                i += 1;
                let hi = if p[i] == '\\' {
                    i += 1;
                    *p.get(i)?
                } else {
                    p[i]
                };
                i += 1;
                if lo > hi {
                    return None;
                }
                if lo <= c && c <= hi {
                    matched = true;
                }
            } else if c == lo {
                matched = true;
            }
        }
    }
    fn go(p: &[char], v: &[char]) -> bool {
        if p.is_empty() {
            return v.is_empty();
        }
        match p[0] {
            '*' => {
                // Collapse consecutive stars; * does not cross '/'.
                let rest = &p[p.iter().take_while(|c| **c == '*').count()..];
                if go(rest, v) {
                    return true;
                }
                !v.is_empty() && v[0] != '/' && go(p, &v[1..])
            }
            '?' => !v.is_empty() && v[0] != '/' && go(&p[1..], &v[1..]),
            '[' => {
                if v.is_empty() || v[0] == '/' {
                    return false;
                }
                match class(&p[1..], v[0]) {
                    Some((true, used)) => go(&p[1 + used..], &v[1..]),
                    _ => false,
                }
            }
            '\\' => {
                p.len() > 1 && !v.is_empty() && v[0] == p[1] && go(&p[2..], &v[1..])
            }
            c => !v.is_empty() && v[0] == c && go(&p[1..], &v[1..]),
        }
    }
    go(&p, &v)
}

/// Comma-separated include/exclude filter used by `SENSORS`, `FAN_SENSORS`, and
/// `NICS`. Leading `-` makes it a blacklist; only `*` triggers wildcard
/// matching in Go, so `?`/`[...]` entries there are exact-only.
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
                if item.contains('*') {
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
            if pattern.contains('*') && wildcard_match(pattern, name) {
                return !self.is_blacklist;
            }
        }
        self.is_blacklist
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_path_match_semantics() {
        assert!(wildcard_match("web[12]", "web1"));
        assert!(!wildcard_match("web[12]", "web3"));
        assert!(wildcard_match("web[^12]", "web3"));
        assert!(wildcard_match("web[a-c]", "webb"));
        assert!(!wildcard_match("web[a-c]", "webd"));
        assert!(wildcard_match("eth?", "eth0"));
        assert!(!wildcard_match("eth?", "eth"));
        assert!(wildcard_match("*", "anything"));
        assert!(!wildcard_match("*", "a/b"));
        assert!(wildcard_match(r"web\*", "web*"));
        assert!(!wildcard_match("[unterminated", "x"));
        assert!(!wildcard_match("[z-a]", "m"));
        // NameFilter: '?' is exact-only, like Go SENSORS/NICS.
        let filter = NameFilter::parse("eth?");
        assert!(!filter.allows("eth0"));
        assert!(filter.allows("eth?"));
        let filter = NameFilter::parse("eth*");
        assert!(filter.allows("eth0"));
    }
}
