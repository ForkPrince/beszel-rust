use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const FINGERPRINT_FILE_NAME: &str = "fingerprint";
const KNOWN_BAD_UUID: &str = "03000200-0400-0500-0006-000700080009";

/// Hex-encoded first 24 bytes of SHA-256 of the system identity material.
pub fn get_fingerprint(data_dir: &str, hostname: &str, cpu_model: &str) -> String {
    if !data_dir.is_empty() {
        if let Ok(fp) = read_fingerprint(data_dir) {
            return fp;
        }
    }
    let fp = generate_fingerprint(hostname, cpu_model);
    if !data_dir.is_empty() {
        let _ = save_fingerprint(data_dir, &fp);
    }
    fp
}

pub fn generate_fingerprint(hostname: &str, cpu_model: &str) -> String {
    let mut material = host_id().unwrap_or_default();
    if material.is_empty() || material == KNOWN_BAD_UUID {
        let mut host = hostname.to_string();
        if host.is_empty() {
            host = crate::monitoring::system::hostname();
        }
        let mut model = cpu_model.to_string();
        if model.is_empty() {
            model = crate::monitoring::system::cpu_model();
        }
        material = format!("{host}{model}");
    }
    hash_fingerprint(&material)
}

pub fn hash_fingerprint(material: &str) -> String {
    let digest = Sha256::digest(material.as_bytes());
    let mut out = String::with_capacity(48);
    for b in &digest[..24] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Read a host identifier from common Linux sources. Mirrors the behavior of
/// gopsutil's `host.HostID` closely enough for stable fingerprints.
fn host_id() -> Option<String> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        if let Some(id) = crate::monitoring::platform::host_id() {
            if !id.chars().all(|c| c == '0' || c == '-') {
                return Some(id);
            }
        }
    }
    for path in [
        "/sys/class/dmi/id/product_uuid",
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
    ] {
        if let Ok(contents) = fs::read_to_string(path) {
            let value = contents.trim().to_string();
            if !value.is_empty() && !value.chars().all(|c| c == '0' || c == '-') {
                return Some(value);
            }
        }
    }
    None
}

pub fn read_fingerprint(data_dir: &str) -> Result<String, String> {
    let path = Path::new(data_dir).join(FINGERPRINT_FILE_NAME);
    let contents = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        Err("fingerprint file is empty".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

pub fn save_fingerprint(data_dir: &str, fingerprint: &str) -> Result<(), String> {
    fs::write(
        Path::new(data_dir).join(FINGERPRINT_FILE_NAME),
        fingerprint.as_bytes(),
    )
    .map_err(|e| e.to_string())
}

pub fn delete_fingerprint(data_dir: &str) -> Result<(), String> {
    let path = Path::new(data_dir).join(FINGERPRINT_FILE_NAME);
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_48_hex_chars() {
        let fp = hash_fingerprint("hello");
        assert_eq!(fp.len(), 48);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(fp, hash_fingerprint("hello"));
    }

    #[test]
    fn saved_fingerprint_wins() {
        let dir = tempfile::tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap();
        save_fingerprint(dir_str, "custom-fp").unwrap();
        assert_eq!(get_fingerprint(dir_str, "host", "cpu"), "custom-fp");
        delete_fingerprint(dir_str).unwrap();
        assert!(delete_fingerprint(dir_str).is_ok());
        let generated = get_fingerprint(dir_str, "host", "cpu");
        assert_eq!(generated.len(), 48);
        assert_eq!(read_fingerprint(dir_str).unwrap(), generated);
    }
}
