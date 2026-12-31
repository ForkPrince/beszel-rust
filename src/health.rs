use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const HEALTH_FILENAME: &str = "beszel_health";

static WRITTEN: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn health_file_paths() -> Vec<PathBuf> {
    let tmp = std::env::temp_dir().join(HEALTH_FILENAME);
    if cfg!(target_os = "linux") {
        vec![PathBuf::from("/dev/shm").join(HEALTH_FILENAME), tmp]
    } else {
        vec![tmp]
    }
}

/// Check whether the agent has recently written its health file.
pub fn check() -> Result<(), String> {
    let mut newest: Option<SystemTime> = None;
    for path in health_file_paths() {
        if let Ok(meta) = fs::metadata(&path) {
            if let Ok(modified) = meta.modified() {
                if newest.map(|n| modified > n).unwrap_or(true) {
                    newest = Some(modified);
                }
            }
        }
    }
    let Some(newest) = newest else {
        return Err("health file not found".to_string());
    };
    let age = SystemTime::now()
        .duration_since(newest)
        .unwrap_or(Duration::ZERO);
    if age > Duration::from_secs(91) {
        return Err("over 90 seconds since last connection".to_string());
    }
    Ok(())
}

/// Touch the health file in the first writable location.
pub fn update() -> Result<(), String> {
    let mut last_err = String::from("no writable health file location");
    for path in health_file_paths() {
        match File::create(&path) {
            Ok(_) => {
                let mut written = WRITTEN.lock().unwrap();
                if !written.contains(&path) {
                    written.push(path);
                }
                return Ok(());
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

/// Remove health files on shutdown.
pub fn cleanup() -> Result<(), String> {
    let mut written = WRITTEN.lock().unwrap();
    while !written.is_empty() {
        if let Err(e) = fs::remove_file(&written[0]) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.to_string());
            }
        }
        written.remove(0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_then_check_is_healthy() {
        update().unwrap();
        assert!(check().is_ok());
        cleanup().unwrap();
    }
}
