//! Self-update from the rolling `latest` GitHub release.
//!
//! The build system already publishes everything needed: raw per-arch
//! binaries (`beszel-agent-linux-<arch>`) plus a `checksums.txt`, on
//! every push to main. So updating is: compare the running binary's
//! SHA-256 with the published one, and if they differ, download the
//! asset, verify it, smoke-test it, and atomically rename it over the
//! current executable. No version comparison is needed (or possible)
//! for a rolling release; the checksum *is* the version.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_BASE_URL: &str = "https://github.com/ForkPrince/beszel-rust/releases/download/latest";

/// Release asset name for this architecture, matching the CI matrix.
pub fn asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("beszel-agent-linux-amd64"),
        ("linux", "aarch64") => Some("beszel-agent-linux-arm64"),
        ("linux", "arm") if cfg!(target_feature = "v7") => {
            Some("beszel-agent-linux-arm")
        }
        ("linux", "arm") if cfg!(target_feature = "v6") => {
            Some("beszel-agent-linux-arm6")
        }
        ("linux", "arm") => Some("beszel-agent-linux-arm5"),
        ("linux", "powerpc64") => Some("beszel-agent-linux-ppc64le"),
        ("linux", "x86") => Some("beszel-agent-linux-386"),
        ("linux", "riscv64") => Some("beszel-agent-linux-riscv64"),
        ("windows", "x86_64") => Some("beszel-agent-windows-amd64.exe"),
        ("windows", "aarch64") => Some("beszel-agent-windows-arm64.exe"),
        ("windows", "x86") => Some("beszel-agent-windows-386.exe"),
        ("macos", "aarch64") => Some("beszel-agent-darwin-arm64"),
        ("macos", "x86_64") => Some("beszel-agent-darwin-amd64"),
        _ => None,
    }
}

fn base_url(use_mirror: bool) -> String {
    if let Ok(url) = std::env::var("BESZEL_AGENT_UPDATE_URL") {
        if !url.is_empty() {
            return url.trim_end_matches('/').to_string();
        }
    }
    if use_mirror {
        // Same mirror style the Go agent's -c flag uses.
        return format!("https://gh-proxy.com/{DEFAULT_BASE_URL}");
    }
    DEFAULT_BASE_URL.to_string()
}

/// Parse `checksums.txt` (sha256sum format) for one asset.
pub fn checksum_for(checksums: &str, asset: &str) -> Option<String> {
    for line in checksums.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name.trim_start_matches('*') == asset {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let resp = client
        .get(url)
        .timeout(Duration::from_secs(120))
        .header(reqwest::header::USER_AGENT, "beszel-agent")
        .send()
        .await
        .map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download failed: {url} returned {}", resp.status()));
    }
    resp.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("download failed: {e}"))
}

fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

fn entware_detected() -> bool {
    !command_exists("systemctl")
        && !command_exists("rc-service")
        && !command_exists("procd")
        && Path::new("/opt/etc/init.d/rc.func").exists()
        && Path::new("/opt/etc/init.d/S99beszel-agent").exists()
}

#[cfg(any(target_os = "linux", test))]
fn has_other_pid(pidof_output: &str, self_pid: u32) -> bool {
    pidof_output
        .split_whitespace()
        .any(|pid| pid != self_pid.to_string())
}

#[cfg(target_os = "linux")]
fn restart_entware() -> bool {
    let output = std::process::Command::new("pidof")
        .arg("beszel-agent")
        .output();
    let pids = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).to_string(),
        Err(_) => return false,
    };
    if !has_other_pid(&pids, std::process::id()) {
        return true;
    }
    println!("Restarting beszel-agent via Entware…");
    std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "sleep 2; /opt/etc/init.d/S99beszel-agent restart >/dev/null 2>&1 || logger -t beszel-agent 'Restart after update failed'",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

fn restart_service() {
    #[cfg(target_os = "windows")]
    {
        let run = |args: &[&str]| {
            std::process::Command::new("sc.exe")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        if run(&["query", "beszel-agent"]) {
            println!("Restarting beszel-agent service via Windows service manager…");
            if run(&["stop", "beszel-agent"]) && run(&["start", "beszel-agent"]) {
                println!("Service restarted successfully");
            } else {
                eprintln!("Warning: failed to restart service. Please restart it manually.");
            }
        }
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let label = "com.beszel.agent";
        // install.sh registers a LaunchDaemon (system domain); a
        // per-user LaunchAgent would be in the gui domain.
        let domains = [
            "system".to_string(),
            format!("gui/{}", unsafe { libc::getuid() }),
        ];
        let mut target = String::new();
        let mut loaded = false;
        for domain in &domains {
            target = format!("{domain}/{label}");
            loaded = std::process::Command::new("launchctl")
                .args(["print", &target])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if loaded {
                break;
            }
        }
        if loaded {
            println!("Restarting {label} via launchd…");
            let ok = std::process::Command::new("launchctl")
                .args(["kickstart", "-k", &target])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                println!("Service restarted successfully");
            } else {
                eprintln!("Warning: failed to restart service. Please restart it manually.");
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    {
    // Only restart a service that is actually running, like upstream.
    let run = |cmd: &str, args: &[&str]| {
        std::process::Command::new(cmd)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if entware_detected() {
        if restart_entware() {
            println!("Service restarted successfully");
        } else {
            eprintln!("Warning: failed to restart service. Please restart it manually.");
        }
    } else if run("systemctl", &["is-active", "beszel-agent.service"]) {
        println!("Restarting beszel-agent.service via systemd…");
        if run("systemctl", &["restart", "beszel-agent.service"]) {
            println!("Service restarted successfully");
        } else {
            eprintln!("Warning: failed to restart service. Please restart it manually.");
        }
    } else if run("rc-service", &["beszel-agent", "status"]) {
        println!("Restarting beszel-agent via OpenRC…");
        if run("rc-service", &["beszel-agent", "restart"]) {
            println!("Service restarted successfully");
        } else {
            eprintln!("Warning: failed to restart service. Please restart it manually.");
        }
    }
    }
}

/// Update the running executable in place. Returns Ok(true) if a new
/// binary was installed, Ok(false) if already up to date.
pub async fn update(use_mirror: bool) -> Result<bool, String> {
    let asset = asset_name().ok_or_else(|| {
        format!(
            "self-update is not available for architecture {}",
            std::env::consts::ARCH
        )
    })?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Resolve symlinks so we replace the real file, not the link.
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let base = base_url(use_mirror);
    let client = crate::config::http_client();

    println!("Checking for updates…");
    let checksums = fetch(&client, &format!("{base}/checksums.txt")).await?;
    let expected = checksum_for(&String::from_utf8_lossy(&checksums), asset)
        .ok_or_else(|| format!("no checksum published for {asset}"))?;

    if sha256_file(&exe)? == expected {
        println!("Already up to date.");
        return Ok(false);
    }

    println!("Downloading {asset}…");
    let binary = fetch(&client, &format!("{base}/{asset}")).await?;
    let actual = sha256_hex(&binary);
    if actual != expected {
        return Err(format!(
            "checksum mismatch for {asset}: expected {expected}, got {actual}"
        ));
    }

    // Stage next to the executable so the final rename is atomic and
    // on the same filesystem.
    let dir = exe.parent().unwrap_or(Path::new("."));
    let staged: PathBuf = dir.join(format!(
        ".beszel-agent.update.{}{}",
        std::process::id(),
        if cfg!(windows) { ".exe" } else { "" }
    ));
    let result = (|| -> Result<(), String> {
        std::fs::write(&staged, &binary).map_err(|e| {
            format!(
                "cannot write {} (need write permission on {}): {e}",
                staged.display(),
                dir.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        // Smoke-test before replacing anything.
        let output = std::process::Command::new(&staged)
            .arg("--version")
            .output()
            .map_err(|e| format!("downloaded binary does not run: {e}"))?;
        let version = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || !version.starts_with("beszel-agent ") {
            return Err(format!(
                "downloaded binary failed smoke test: {}",
                version.trim()
            ));
        }
        println!("Updating to {}…", version.trim());
        #[cfg(windows)]
        {
            let old = exe.with_extension("exe.old");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&exe, &old)
                .map_err(|e| format!("cannot move {} aside: {e}", exe.display()))?;
            if let Err(e) = std::fs::rename(&staged, &exe) {
                let _ = std::fs::rename(&old, &exe);
                return Err(format!("cannot replace {}: {e}", exe.display()));
            }
            let _ = std::fs::remove_file(&old);
        }
        #[cfg(not(windows))]
        std::fs::rename(&staged, &exe)
            .map_err(|e| format!("cannot replace {}: {e}", exe.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result?;

    if cfg!(target_os = "linux") && !entware_detected() {
        let _ = std::process::Command::new("chown")
            .arg("beszel:beszel")
            .arg(&exe)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("restorecon")
        .arg(&exe)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    println!("Updated successfully.");
    restart_service();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_checksums() {
        let text = "abc123  beszel-agent-linux-amd64\ndef456 *beszel-agent-linux-arm64\n";
        assert_eq!(
            checksum_for(text, "beszel-agent-linux-amd64").unwrap(),
            "abc123"
        );
        assert_eq!(
            checksum_for(text, "beszel-agent-linux-arm64").unwrap(),
            "def456"
        );
        assert!(checksum_for(text, "beszel-agent-linux-riscv64").is_none());
    }

    #[test]
    fn entware_pid_detection() {
        assert!(has_other_pid("123 456", 123));
        assert!(!has_other_pid("123", 123));
        assert!(!has_other_pid("", 123));
    }

    #[test]
    fn hashes_known_input() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
