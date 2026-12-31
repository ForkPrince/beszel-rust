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

/// Host identifier exactly as gopsutil's host.HostID formats it, so a
/// fresh data dir produces the same fingerprint as the Go agent instead
/// of registering as a new system: product_uuid lowercased, else
/// /etc/machine-id reformatted with dashes (8-4-4-4-12), else boot_id
/// lowercased. HOST_SYS/HOST_ETC/HOST_PROC roots are honoured like
/// gopsutil. Note there is deliberately no all-zero check: Go uses an
/// all-zero UUID as-is (only the known-bad UUID falls back, in
/// generate_fingerprint).
fn host_id() -> Option<String> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        if let Some(id) = crate::monitoring::platform::host_id() {
            if !id.is_empty() {
                return Some(id.to_lowercase());
            }
        }
        return None;
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let root = |var: &str, default: &str| {
            std::env::var(var)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        let read_first_line = |path: String| {
            fs::read_to_string(path)
                .ok()
                .and_then(|c| c.lines().next().map(|l| l.trim().to_string()))
        };
        host_id_from_sources(
            read_first_line(format!(
                "{}/class/dmi/id/product_uuid",
                root("HOST_SYS", "/sys")
            )),
            read_first_line(format!("{}/machine-id", root("HOST_ETC", "/etc"))),
            read_first_line(format!(
                "{}/sys/kernel/random/boot_id",
                root("HOST_PROC", "/proc")
            )),
        )
    }
}

#[cfg(any(not(any(target_os = "windows", target_os = "macos")), test))]
fn host_id_from_sources(
    product_uuid: Option<String>,
    machine_id: Option<String>,
    boot_id: Option<String>,
) -> Option<String> {
    if let Some(uuid) = product_uuid.filter(|v| !v.is_empty()) {
        return Some(uuid.to_lowercase());
    }
    if let Some(id) = machine_id.filter(|v| v.len() == 32) {
        return Some(format!(
            "{}-{}-{}-{}-{}",
            &id[0..8],
            &id[8..12],
            &id[12..16],
            &id[16..20],
            &id[20..32]
        ));
    }
    boot_id
        .filter(|v| !v.is_empty())
        .map(|v| v.to_lowercase())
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
    fn host_id_matches_gopsutil_formatting() {
        assert_eq!(
            host_id_from_sources(
                Some("ABCDEF01-2345-6789-ABCD-EF0123456789".into()),
                Some("0123456789abcdef0123456789abcdef".into()),
                None
            )
            .as_deref(),
            Some("abcdef01-2345-6789-abcd-ef0123456789")
        );
        assert_eq!(
            host_id_from_sources(
                None,
                Some("0123456789abcdef0123456789abcdef".into()),
                None
            )
            .as_deref(),
            Some("01234567-89ab-cdef-0123-456789abcdef")
        );
        assert_eq!(
            host_id_from_sources(None, Some("short".into()), Some("BOOT-ID".into())).as_deref(),
            Some("boot-id")
        );
        assert_eq!(host_id_from_sources(None, None, None), None);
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
