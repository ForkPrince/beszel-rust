use crate::config::get_env;
use crate::monitoring::run_command_with_status;
use crate::wire::{SmartAttribute, SmartData};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

#[derive(Clone, Debug, Default)]
pub struct SmartManager {
    data: BTreeMap<String, SmartData>,
    warned_missing_smartctl: bool,
    /// Last reading per target key ("name|dtype"), reused while a disk is
    /// in standby so it does not disappear from the hub.
    last: HashMap<String, SmartData>,
    /// Targets already woken once this run to collect them at least once.
    woken: HashSet<String>,
    scan_cache: Option<(std::time::Instant, Vec<SmartDevice>, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SmartDevice {
    name: String,
    dtype: String,
    explicit: bool,
}

fn is_executable(path: &std::path::Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
    }
    #[cfg(not(unix))]
    true
}

/// smartctl discovery like Go: PATH, then the Windows install location,
/// then Homebrew (launchd/systemd PATH often misses it on macOS).
fn smartctl_path() -> Option<std::path::PathBuf> {
    let file = if cfg!(windows) {
        "smartctl.exe"
    } else {
        "smartctl"
    };
    if let Some(paths) = std::env::var_os("PATH") {
        if let Some(found) = std::env::split_paths(&paths)
            .map(|dir| dir.join(file))
            .find(|path| is_executable(path))
        {
            return Some(found);
        }
    }
    #[cfg(windows)]
    {
        let location =
            std::path::PathBuf::from(r"C:\Program Files\smartmontools\bin\smartctl.exe");
        if location.is_file() {
            return Some(location);
        }
    }
    let homebrew = if cfg!(target_os = "macos") {
        Some(std::path::PathBuf::from("/opt/homebrew/bin/smartctl"))
    } else if cfg!(target_os = "linux") {
        Some(std::path::PathBuf::from(
            "/home/linuxbrew/.linuxbrew/bin/smartctl",
        ))
    } else {
        None
    };
    homebrew.filter(|path| is_executable(path))
}

/// SMART_DEVICES entries, Go semantics: split on the separator, each entry
/// is name[:dtype] cut at the first colon, dtype lowercased and explicit.
/// An entry with no name is an error; no entries at all disables SMART.
fn parse_configured_devices(raw: &str, separator: &str) -> Result<Vec<SmartDevice>, String> {
    let mut devices = Vec::new();
    for entry in raw.split(separator) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (name, dtype) = match entry.split_once(':') {
            Some((name, dtype)) => (name.trim(), dtype.trim().to_ascii_lowercase()),
            None => (entry, String::new()),
        };
        if name.is_empty() {
            return Err(format!("invalid SMART_DEVICES entry {entry:?}"));
        }
        devices.push(SmartDevice {
            name: name.to_string(),
            explicit: !dtype.is_empty(),
            dtype,
        });
    }
    if devices.is_empty() {
        return Err("no valid SMART data found".to_string());
    }
    Ok(devices)
}

/// Merge SMART_DEVICES into the scanned devices, like Go: a configured
/// entry with a type replaces the scanned entry for the same path when it
/// was scanned exactly once; otherwise it is added (extra RAID members
/// sharing a controller path). Duplicates are dropped.
fn merge_devices(scanned: Vec<SmartDevice>, configured: Vec<SmartDevice>) -> Vec<SmartDevice> {
    let mut devices = scanned;
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    for device in &devices {
        *name_counts.entry(device.name.clone()).or_insert(0) += 1;
    }
    for device in configured {
        if let Some(existing) = devices
            .iter_mut()
            .find(|d| d.name == device.name && d.dtype == device.dtype)
        {
            existing.explicit = existing.explicit || device.explicit;
            continue;
        }
        if name_counts.get(&device.name).copied().unwrap_or(0) == 1 {
            if !device.dtype.is_empty() {
                if let Some(existing) = devices.iter_mut().find(|d| d.name == device.name) {
                    *existing = device.clone();
                }
                name_counts.insert(device.name.clone(), 0);
            }
            continue;
        }
        devices.push(device);
    }
    let mut seen: HashSet<(String, String)> = HashSet::new();
    devices.retain(|d| !d.name.is_empty() && seen.insert((d.name.clone(), d.dtype.clone())));
    devices
}

fn is_nvme_controller_path(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match base.strip_prefix("nvme") {
        Some(suffix) => !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// smartctl queries to try for a device, in order, like Go: an explicit
/// SMART_DEVICES type is used as-is; scanned ata/scsi types are often
/// wrong (SATA behind a SAS HBA or in Docker), so auto-detect first, with
/// sat as a further fallback for scsi; NVMe controller paths fall back to
/// their first namespace.
fn attempts_for(device: &SmartDevice, excluded: &HashSet<String>) -> Vec<(String, String)> {
    let dtype = device.dtype.to_ascii_lowercase();
    let mut attempts: Vec<(String, String)> = if device.explicit {
        vec![(device.name.clone(), device.dtype.clone())]
    } else if dtype == "scsi" {
        vec![
            (device.name.clone(), String::new()),
            (device.name.clone(), "sat".to_string()),
        ]
    } else if dtype == "ata" {
        vec![(device.name.clone(), String::new())]
    } else {
        vec![(device.name.clone(), device.dtype.clone())]
    };
    if is_nvme_controller_path(&device.name) && (dtype.is_empty() || dtype == "nvme") {
        let namespace = format!("{}n1", device.name);
        if !excluded.contains(&namespace) {
            attempts.push((namespace, device.dtype.clone()));
        }
    }
    attempts
}

fn smartctl_args(path: &str, dtype: &str, ata: bool, standby: bool) -> Vec<String> {
    let mut args = Vec::new();
    if !dtype.is_empty() {
        args.push("-d".to_string());
        args.push(dtype.to_string());
    }
    args.push("-a".to_string());
    args.push("--json=c".to_string());
    let lower = dtype.to_ascii_lowercase();
    if ata || lower == "sat" || lower == "ata" {
        args.push("-l".to_string());
        args.push("devstat".to_string());
    }
    if standby {
        args.push("-n".to_string());
        args.push("standby".to_string());
    }
    args.push(path.to_string());
    args
}

/// smartctl skipped the device because -n standby found it in a low-power
/// mode: exit bit 1 plus its "Device is in X mode" message.
fn is_standby(output: &str, exit_code: Option<i32>) -> bool {
    if exit_code.unwrap_or(0) & 2 == 0 {
        return false;
    }
    let upper = output.to_ascii_uppercase();
    upper.contains("DEVICE IS IN ") && upper.contains(" MODE")
}

/// NVMe 128-bit counter: None when it overflows u64.
fn nvme_counter(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else if n.is_f64() && n.as_f64().is_some_and(|f| f >= 18446744073709551616.0) {
                None
            } else {
                Some(json_u64(v))
            }
        }
        Value::String(s) => match s.trim().parse::<u64>() {
            Ok(u) => Some(u),
            Err(e) if e.kind() == &std::num::IntErrorKind::PosOverflow => None,
            Err(_) => Some(0),
        },
        _ => Some(0),
    }
}

fn json_u64(v: &Value) -> u64 {
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|i| i.max(0) as u64))
            .or_else(|| n.as_f64().map(|f| f.max(0.0) as u64))
            .unwrap_or(0),
        Value::String(s) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn json_i64(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_i64().unwrap_or_else(|| n.as_u64().unwrap_or(0) as i64),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn json_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn parse_raw_value(raw: &Value) -> (u64, String) {
    let string = raw
        .get("string")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(parsed) = parse_raw_value_string(&string) {
        return (parsed, string);
    }
    let val = raw.get("value").map(json_u64).unwrap_or(0);
    (val, string)
}

fn parse_raw_value_string(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(v) = value.parse::<u64>() {
        return Some(v);
    }
    if let Some(idx) = value.find('h') {
        if idx > 0 {
            if let Ok(v) = value[..idx].trim().parse::<f64>() {
                return Some(v.max(0.0) as u64);
            }
        }
    }
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if let Ok(v) = value[i..end].parse::<u64>() {
                return Some(v);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

fn parse_smartctl(output: &str, dtype: &str) -> Option<SmartData> {
    let root: Value = serde_json::from_str(output).ok()?;
    let serial = json_str(&root, "serial_number").to_string();
    if serial.is_empty() {
        return None;
    }
    let device = root.get("device").cloned().unwrap_or(Value::Null);
    let model = json_str(&root, "model_name").to_string();
    let scsi_model = json_str(&root, "scsi_model_name").to_string();
    let vendor = json_str(&root, "scsi_vendor").to_string();
    let product = json_str(&root, "scsi_product").to_string();
    let fields = [
        vendor.as_str(),
        product.as_str(),
        model.as_str(),
        scsi_model.as_str(),
    ]
    .join(" ")
    .to_ascii_uppercase();
    for bad in ["IET", "VIRTUAL", "QEMU", "VBOX", "VMWARE", "MSFT"] {
        if fields.contains(bad) {
            return None;
        }
    }
    let protocol = json_str(&device, "protocol").to_ascii_uppercase();
    let device_type = json_str(&device, "type").to_string();
    let is_nvme = protocol == "NVME"
        || root.get("nvme_smart_health_information_log").is_some()
        || device_type.eq_ignore_ascii_case("nvme");
    let is_scsi = protocol == "SCSI";

    let mut data = SmartData {
        model_name: if is_scsi && model.is_empty() {
            scsi_model.clone()
        } else {
            model.clone()
        },
        serial_number: serial.clone(),
        firmware_version: if is_scsi {
            json_str(&root, "scsi_revision").to_string()
        } else {
            json_str(&root, "firmware_version").to_string()
        },
        capacity: root
            .get("user_capacity")
            .map(|v| json_u64(v.get("bytes").unwrap_or(v)))
            .unwrap_or(0),
        ..Default::default()
    };
    let passed = root
        .get("smart_status")
        .and_then(|v| v.get("passed"))
        .and_then(|v| v.as_bool());
    data.smart_status = match passed {
        None => "UNKNOWN".to_string(),
        Some(true) => "PASSED".to_string(),
        Some(false) => "FAILED".to_string(),
    };
    data.disk_name = json_str(&device, "name").to_string();
    data.disk_type = if dtype.is_empty() {
        device_type
    } else {
        dtype.to_string()
    };

    if is_nvme {
        let log = root.get("nvme_smart_health_information_log")?;
        let temp = json_i64(log.get("temperature").unwrap_or(&Value::Null));
        data.temperature = temp.clamp(0, 255) as u8;
        if data.capacity == 0 {
            data.capacity = root.get("nvme_total_capacity").map(json_u64).unwrap_or(0);
        }
        let mut attrs = Vec::new();
        let mut add = |name: &str, v: u64| {
            attrs.push(SmartAttribute {
                id: 0,
                name: name.to_string(),
                value: 0,
                worst: 0,
                threshold: 0,
                raw_value: v,
                raw_string: String::new(),
                when_failed: String::new(),
            });
        };
        add(
            "CriticalWarning",
            log.get("critical_warning").map(json_u64).unwrap_or(0),
        );
        add("Temperature", data.temperature as u64);
        add(
            "AvailableSpare",
            log.get("available_spare").map(json_u64).unwrap_or(0),
        );
        add(
            "AvailableSpareThreshold",
            log.get("available_spare_threshold")
                .map(json_u64)
                .unwrap_or(0),
        );
        add(
            "PercentageUsed",
            log.get("percentage_used").map(json_u64).unwrap_or(0),
        );
        for (json_key, name) in [
            ("data_units_read", "DataUnitsRead"),
            ("data_units_written", "DataUnitsWritten"),
            ("host_reads", "HostReads"),
            ("host_writes", "HostWrites"),
            ("controller_busy_time", "ControllerBusyTime"),
            ("power_cycles", "PowerCycles"),
            ("power_on_hours", "PowerOnHours"),
            ("unsafe_shutdowns", "UnsafeShutdowns"),
            ("media_errors", "MediaErrors"),
            ("num_err_log_entries", "NumErrLogEntries"),
        ] {
            // 128-bit counters past u64 are reported invalid, not as
            // a made-up saturated number, like Go.
            let (raw_value, raw_string) =
                match log.get(json_key).map(nvme_counter).unwrap_or(Some(0)) {
                    Some(value) => (value, String::new()),
                    None => (0, "invalid (out of range)".to_string()),
                };
            attrs.push(SmartAttribute {
                id: 0,
                name: name.to_string(),
                value: 0,
                worst: 0,
                threshold: 0,
                raw_value,
                raw_string,
                when_failed: String::new(),
            });
        }
        for (json_key, name) in [
            ("warning_temp_time", "WarningTempTime"),
            ("critical_comp_time", "CriticalCompTime"),
        ] {
            attrs.push(SmartAttribute {
                id: 0,
                name: name.to_string(),
                value: 0,
                worst: 0,
                threshold: 0,
                raw_value: log.get(json_key).map(json_u64).unwrap_or(0),
                raw_string: String::new(),
                when_failed: String::new(),
            });
        }
        data.attributes = attrs;
        return Some(data);
    }

    if is_scsi {
        let temp = root
            .get("temperature")
            .and_then(|v| v.get("current"))
            .map(json_i64)
            .unwrap_or(0);
        data.temperature = temp.clamp(0, 255) as u8;
        if data.model_name.is_empty() {
            data.model_name = scsi_model;
        }
        let mut attrs = Vec::new();
        let mut add = |name: &str, v: u64| {
            attrs.push(SmartAttribute {
                id: 0,
                name: name.to_string(),
                value: 0,
                worst: 0,
                threshold: 0,
                raw_value: v,
                raw_string: String::new(),
                when_failed: String::new(),
            });
        };
        let pot = root.get("power_on_time");
        add(
            "PowerOnHours",
            pot.and_then(|v| v.get("hours")).map(json_u64).unwrap_or(0),
        );
        add(
            "PowerOnMinutes",
            pot.and_then(|v| v.get("minutes"))
                .map(json_u64)
                .unwrap_or(0),
        );
        add(
            "GrownDefectList",
            root.get("scsi_grown_defect_list")
                .map(json_u64)
                .unwrap_or(0),
        );
        let cycles = root.get("scsi_start_stop_cycle_counter");
        add(
            "StartStopCycles",
            cycles
                .and_then(|v| v.get("accumulated_start_stop_cycles"))
                .map(json_u64)
                .unwrap_or(0),
        );
        add(
            "LoadUnloadCycles",
            cycles
                .and_then(|v| v.get("accumulated_load_unload_cycles"))
                .map(json_u64)
                .unwrap_or(0),
        );
        add(
            "StartStopSpecified",
            cycles
                .and_then(|v| v.get("specified_cycle_count_over_device_lifetime"))
                .map(json_u64)
                .unwrap_or(0),
        );
        add(
            "LoadUnloadSpecified",
            cycles
                .and_then(|v| v.get("specified_load_unload_count_over_device_lifetime"))
                .map(json_u64)
                .unwrap_or(0),
        );
        if let Some(log) = root.get("scsi_error_counter_log") {
            for (prefix, key) in [("Read", "read"), ("Write", "write"), ("Verify", "verify")] {
                if let Some(counter) = log.get(key) {
                    add(
                        &format!("{prefix}TotalErrorsCorrected"),
                        counter
                            .get("total_errors_corrected")
                            .map(json_u64)
                            .unwrap_or(0),
                    );
                    add(
                        &format!("{prefix}TotalUncorrectedErrors"),
                        counter
                            .get("total_uncorrected_errors")
                            .map(json_u64)
                            .unwrap_or(0),
                    );
                    add(
                        &format!("{prefix}CorrectionAlgorithmInvocations"),
                        counter
                            .get("correction_algorithm_invocations")
                            .map(json_u64)
                            .unwrap_or(0),
                    );
                    if let Some(gb) = counter
                        .get("gigabytes_processed")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.replace(',', "").parse::<u64>().ok())
                    {
                        add(&format!("{prefix}GigabytesProcessed"), gb);
                    }
                }
            }
        }
        data.attributes = attrs;
        return Some(data);
    }

    // ATA
    let temp = root
        .get("temperature")
        .and_then(|v| v.get("current"))
        .map(json_i64)
        .unwrap_or(0);
    data.temperature = temp.clamp(0, 255) as u8;
    let table = root
        .get("ata_smart_attributes")
        .and_then(|v| v.get("table"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut attrs = Vec::new();
    for attr in table {
        let (raw_value, raw_string) = attr
            .get("raw")
            .map(parse_raw_value)
            .unwrap_or((0, String::new()));
        attrs.push(SmartAttribute {
            id: json_u64(attr.get("id").unwrap_or(&Value::Null)) as u16,
            name: json_str(&attr, "name").to_string(),
            value: json_u64(attr.get("value").unwrap_or(&Value::Null)) as u16,
            worst: json_u64(attr.get("worst").unwrap_or(&Value::Null)) as u16,
            threshold: json_u64(attr.get("thresh").unwrap_or(&Value::Null)) as u16,
            raw_value,
            raw_string,
            when_failed: json_str(&attr, "when_failed").to_string(),
        });
    }
    if data.temperature == 0 {
        if let Some(pages) = root
            .get("ata_device_statistics")
            .and_then(|v| v.get("pages"))
            .and_then(|v| v.as_array())
        {
            'outer: for page in pages {
                if page.get("number").map(json_u64) != Some(5) {
                    continue;
                }
                if let Some(table) = page.get("table").and_then(|v| v.as_array()) {
                    for entry in table {
                        if json_str(entry, "name").eq_ignore_ascii_case("Current Temperature") {
                            if let Some(v) = entry.get("value").filter(|v| !v.is_null()) {
                                let t = json_i64(v);
                                if (0..=255).contains(&t) {
                                    data.temperature = t as u8;
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if attrs.is_empty() && passed.is_none() && data.temperature == 0 {
        return None;
    }
    data.attributes = attrs;
    Some(data)
}

fn smart_sysfs_root() -> std::path::PathBuf {
    std::env::var("BESZEL_SMART_SYSFS_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/sys"))
}

fn read_trimmed(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|content| content.trim().to_string())
}

fn is_numbered_block_name(name: &str, prefix: &str) -> bool {
    match name.strip_prefix(prefix) {
        Some(suffix) => !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn parse_hex_or_dec_byte(value: &str) -> Option<u8> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u8::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u8>().ok()
    }
}

fn block_capacity_bytes(root: &std::path::Path, class_block: bool, name: &str) -> u64 {
    let size_path = if class_block {
        root.join("class/block").join(name).join("size")
    } else {
        root.join("block").join(name).join("size")
    };
    read_trimmed(&size_path)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|sectors| *sectors != 0)
        .map(|sectors| sectors.saturating_mul(512))
        .unwrap_or(0)
}

fn scan_emmc_devices(root: &std::path::Path) -> Vec<String> {
    let block_dir = root.join("class/block");
    let Ok(entries) = std::fs::read_dir(&block_dir) else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_numbered_block_name(&name, "mmcblk") {
            continue;
        }
        let device_dir = block_dir.join(&name).join("device");
        let has_health = std::fs::read_dir(&device_dir)
            .map(|entries| {
                entries.flatten().any(|entry| {
                    matches!(
                        entry.file_name().to_string_lossy().as_ref(),
                        "pre_eol_info"
                            | "life_time"
                            | "device_life_time_est_typ_a"
                            | "device_life_time_est_typ_b"
                    )
                })
            })
            .unwrap_or(false);
        if has_health {
            devices.push(format!("/dev/{name}"));
        }
    }
    devices.sort();
    devices
}

fn emmc_smart_status(pre_eol: u8) -> &'static str {
    match pre_eol {
        0x01 => "PASSED",
        0x02 => "WARNING",
        0x03 => "FAILED",
        _ => "UNKNOWN",
    }
}

fn emmc_pre_eol_string(pre_eol: u8) -> String {
    match pre_eol {
        0x01 => "0x01 (normal)".to_string(),
        0x02 => "0x02 (warning)".to_string(),
        0x03 => "0x03 (urgent)".to_string(),
        _ => format!("0x{pre_eol:02x}"),
    }
}

fn emmc_life_time_string(value: u8) -> String {
    match value {
        0 => "0x00 (not reported)".to_string(),
        0x01..=0x0a => format!("0x{value:02x} ({}-{}% used)", (value - 1) * 10, value * 10),
        0x0b => "0x0b (>100% used)".to_string(),
        _ => format!("0x{value:02x}"),
    }
}

fn read_emmc_smart_data(root: &std::path::Path, path: &str) -> Option<(String, SmartData)> {
    let base = std::path::Path::new(path).file_name()?.to_string_lossy();
    if !is_numbered_block_name(&base, "mmcblk") {
        return None;
    }
    let device_dir = root.join("class/block").join(base.as_ref()).join("device");
    let pre_eol = read_trimmed(&device_dir.join("pre_eol_info"))
        .and_then(|value| parse_hex_or_dec_byte(&value));
    let life = match read_trimmed(&device_dir.join("life_time")) {
        Some(content) => {
            let fields: Vec<&str> = content.split_whitespace().collect();
            if fields.len() >= 2 {
                let a = parse_hex_or_dec_byte(fields[0]);
                let b = parse_hex_or_dec_byte(fields[1]);
                if a.is_some() || b.is_some() {
                    Some((a.unwrap_or(0), b.unwrap_or(0)))
                } else {
                    None
                }
            } else {
                None
            }
        }
        None => {
            let a = read_trimmed(&device_dir.join("device_life_time_est_typ_a"))
                .and_then(|value| parse_hex_or_dec_byte(&value));
            let b = read_trimmed(&device_dir.join("device_life_time_est_typ_b"))
                .and_then(|value| parse_hex_or_dec_byte(&value));
            if a.is_some() || b.is_some() {
                Some((a.unwrap_or(0), b.unwrap_or(0)))
            } else {
                None
            }
        }
    };
    if pre_eol.is_none() && life.is_none() {
        return None;
    }
    let pre_eol = pre_eol.unwrap_or(0);
    let (life_a, life_b) = life.unwrap_or((0, 0));
    let serial = read_trimmed(&device_dir.join("serial")).unwrap_or_default();
    let dev_path = format!("/dev/{base}");
    let key = if serial.is_empty() {
        dev_path.clone()
    } else {
        serial.clone()
    };
    let attribute = |name: &str, raw_value: u64, raw_string: String| SmartAttribute {
        name: name.to_string(),
        raw_value,
        raw_string,
        ..Default::default()
    };
    Some((
        key,
        SmartData {
            model_name: read_trimmed(&device_dir.join("name")).unwrap_or_default(),
            serial_number: serial,
            firmware_version: read_trimmed(&device_dir.join("prv")).unwrap_or_default(),
            capacity: block_capacity_bytes(root, true, &base),
            smart_status: emmc_smart_status(pre_eol).to_string(),
            disk_name: dev_path,
            disk_type: "emmc".to_string(),
            temperature: 0,
            attributes: vec![
                attribute("PreEOLInfo", pre_eol as u64, emmc_pre_eol_string(pre_eol)),
                attribute(
                    "DeviceLifeTimeEstA",
                    life_a as u64,
                    emmc_life_time_string(life_a),
                ),
                attribute(
                    "DeviceLifeTimeEstB",
                    life_b as u64,
                    emmc_life_time_string(life_b),
                ),
            ],
        },
    ))
}

fn scan_mdraid_devices(root: &std::path::Path) -> Vec<String> {
    let block_dir = root.join("block");
    let Ok(entries) = std::fs::read_dir(&block_dir) else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_numbered_block_name(&name, "md")
            && block_dir.join(&name).join("md/array_state").exists()
        {
            devices.push(format!("/dev/{name}"));
        }
    }
    devices.sort();
    devices
}

#[derive(Default)]
struct MdraidHealth {
    level: String,
    array_state: String,
    degraded: u64,
    faulty_disks: u64,
    populated_disks: u64,
    raid_disks: u64,
    sync_action: String,
    sync_completed: String,
    sync_speed: String,
    mismatch_cnt: u64,
    capacity: u64,
}

fn mdraid_smart_status(health: &MdraidHealth) -> &'static str {
    let state = health.array_state.trim().to_ascii_lowercase();
    if matches!(state.as_str(), "inactive" | "faulty" | "broken" | "stopped") {
        return "FAILED";
    }
    let sync_action = health.sync_action.trim().to_ascii_lowercase();
    if matches!(sync_action.as_str(), "resync" | "recover" | "reshape") {
        return "WARNING";
    }
    if health.faulty_disks > 0 {
        return "FAILED";
    }
    if health.degraded > 0 {
        let sparse = health.populated_disks != 0
            && health.raid_disks > health.populated_disks
            && health.raid_disks - health.populated_disks > health.populated_disks;
        let redundant_mirror = health.level.trim().eq_ignore_ascii_case("raid1")
            && health.degraded < health.raid_disks
            && health.raid_disks - health.degraded >= 2;
        if sparse || redundant_mirror {
            return "WARNING";
        }
        return "FAILED";
    }
    if health.mismatch_cnt > 0 {
        return "WARNING";
    }
    if matches!(
        state.as_str(),
        "clean" | "active" | "active-idle" | "write-pending" | "read-auto" | "readonly"
    ) {
        return "PASSED";
    }
    "UNKNOWN"
}

fn read_mdraid_smart_data(root: &std::path::Path, path: &str) -> Option<(String, SmartData)> {
    let base = std::path::Path::new(path).file_name()?.to_string_lossy();
    if !is_numbered_block_name(&base, "md") {
        return None;
    }
    let md_dir = root.join("block").join(base.as_ref()).join("md");
    let array_state = read_trimmed(&md_dir.join("array_state"))?;
    let read_u64 = |name: &str| {
        read_trimmed(&md_dir.join(name))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let mut faulty_disks = 0;
    let mut populated_disks = 0;
    if let Ok(entries) = std::fs::read_dir(&md_dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("dev-") {
                populated_disks += 1;
                let state = read_trimmed(&entry.path().join("state")).unwrap_or_default();
                if state.contains("faulty") {
                    faulty_disks += 1;
                }
            }
        }
    }
    let health = MdraidHealth {
        level: read_trimmed(&md_dir.join("level")).unwrap_or_default(),
        array_state,
        degraded: read_u64("degraded"),
        faulty_disks,
        populated_disks,
        raid_disks: read_u64("raid_disks"),
        sync_action: read_trimmed(&md_dir.join("sync_action")).unwrap_or_default(),
        sync_completed: read_trimmed(&md_dir.join("sync_completed")).unwrap_or_default(),
        sync_speed: read_trimmed(&md_dir.join("sync_speed")).unwrap_or_default(),
        mismatch_cnt: read_u64("mismatch_cnt"),
        capacity: block_capacity_bytes(root, false, &base),
    };
    let mut attributes = Vec::new();
    for (name, value) in [
        ("ArrayState", health.array_state.as_str()),
        ("RaidLevel", health.level.as_str()),
    ] {
        if !value.is_empty() {
            attributes.push(SmartAttribute {
                name: name.to_string(),
                raw_string: value.to_string(),
                ..Default::default()
            });
        }
    }
    for (name, value) in [
        ("RaidDisks", health.raid_disks),
        ("Degraded", health.degraded),
        ("FaultyDisks", health.faulty_disks),
    ] {
        if value > 0 {
            attributes.push(SmartAttribute {
                name: name.to_string(),
                raw_value: value,
                ..Default::default()
            });
        }
    }
    for (name, value) in [
        ("SyncAction", health.sync_action.as_str()),
        ("SyncCompleted", health.sync_completed.as_str()),
        ("SyncSpeed", health.sync_speed.as_str()),
    ] {
        if !value.is_empty() {
            attributes.push(SmartAttribute {
                name: name.to_string(),
                raw_string: value.to_string(),
                ..Default::default()
            });
        }
    }
    if health.mismatch_cnt > 0 {
        attributes.push(SmartAttribute {
            name: "MismatchCount".to_string(),
            raw_value: health.mismatch_cnt,
            ..Default::default()
        });
    }
    let model = if health.level.is_empty() {
        "Linux MD RAID".to_string()
    } else {
        format!("Linux MD RAID ({})", health.level)
    };
    Some((
        format!("mdraid:{base}"),
        SmartData {
            model_name: model,
            serial_number: String::new(),
            firmware_version: String::new(),
            capacity: health.capacity,
            smart_status: mdraid_smart_status(&health).to_string(),
            disk_name: format!("/dev/{base}"),
            disk_type: "mdraid".to_string(),
            temperature: 0,
            attributes,
        },
    ))
}

fn scan_sysfs_smart_devices(root: &std::path::Path) -> Vec<(String, String)> {
    let mut devices: Vec<(String, String)> = scan_emmc_devices(root)
        .into_iter()
        .map(|path| (path, "emmc".to_string()))
        .collect();
    devices.extend(
        scan_mdraid_devices(root)
            .into_iter()
            .map(|path| (path, "mdraid".to_string())),
    );
    devices
}

impl SmartManager {
    pub async fn refresh(&mut self) -> (bool, Result<(), String>) {
        let sysfs_root = smart_sysfs_root();
        let sysfs_devices: Vec<SmartDevice> = scan_sysfs_smart_devices(&sysfs_root)
            .into_iter()
            .map(|(name, dtype)| SmartDevice {
                name,
                dtype,
                explicit: false,
            })
            .collect();
        let smartctl = smartctl_path();
        if !self.warned_missing_smartctl && smartctl.is_none() {
            self.warned_missing_smartctl = true;
            let collecting = if sysfs_devices.is_empty() {
                "none"
            } else {
                "\"eMMC/mdraid only\""
            };
            log::info!(
                "smartctl not found. Install smartmontools for SMART collecting={collecting} err=exec: \"smartctl\": executable file not found in $PATH"
            );
        }
        // SMART_DEVICES merges with the scan (it does not replace it), so
        // adding one RAID member does not hide every scanned disk. An
        // empty value, or one with no entries, disables SMART entirely.
        let mut configured = Vec::new();
        if let Some(raw) = get_env("SMART_DEVICES") {
            if raw.trim().is_empty() {
                self.data.clear();
                return (false, Err("no valid SMART data found".to_string()));
            }
            let separator = get_env("SMART_DEVICES_SEPARATOR")
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| ",".to_string());
            match parse_configured_devices(&raw, &separator) {
                Ok(devices) => configured = devices,
                Err(err) => return (false, Err(err)),
            }
        }
        let excluded: HashSet<String> = get_env("EXCLUDE_SMART")
            .map(|v| {
                v.split(',')
                    .map(|e| e.trim().to_string())
                    .filter(|e| !e.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        // Scan results (including failures) are cached for 30 minutes,
        // like Go; sysfs devices are rescanned every refresh.
        let (mut scanned, scan_complete) = match &self.scan_cache {
            Some((at, devices, complete))
                if at.elapsed() < Duration::from_secs(30 * 60) =>
            {
                (devices.clone(), *complete)
            }
            _ => {
                let mut devices = Vec::new();
                let mut complete = true;
                if let Some(smartctl) = &smartctl {
                    let program = smartctl.to_string_lossy().to_string();
                    match run_command_with_status(
                        &program,
                        &["--scan", "-j"],
                        Duration::from_secs(10),
                    )
                    .await
                    {
                        Ok((out, _, code)) => {
                            let parsed = serde_json::from_str::<Value>(&out).ok();
                            match parsed
                                .as_ref()
                                .and_then(|v| v.get("devices"))
                                .and_then(|v| v.as_array())
                            {
                                Some(arr) if code == Some(0) => {
                                    for dev in arr {
                                        let name = json_str(dev, "name").to_string();
                                        if name.is_empty() {
                                            continue;
                                        }
                                        devices.push(SmartDevice {
                                            name,
                                            dtype: json_str(dev, "type").to_string(),
                                            explicit: false,
                                        });
                                    }
                                }
                                _ => complete = false,
                            }
                        }
                        Err(_) => complete = false,
                    }
                }
                self.scan_cache = Some((std::time::Instant::now(), devices.clone(), complete));
                (devices, complete)
            }
        };
        scanned.extend(sysfs_devices);
        let devices = merge_devices(scanned, configured);

        let mut data = BTreeMap::new();
        let mut complete = scan_complete;
        for device in devices {
            if excluded.contains(&device.name) {
                continue;
            }
            if device.dtype == "emmc" || device.dtype == "mmc" || device.dtype == "mdraid" {
                let result = if device.dtype == "mdraid" {
                    read_mdraid_smart_data(&sysfs_root, &device.name)
                } else {
                    read_emmc_smart_data(&sysfs_root, &device.name)
                };
                match result {
                    Some((key, parsed)) => {
                        data.entry(key).or_insert(parsed);
                    }
                    None => complete = false,
                }
                continue;
            }
            let Some(smartctl) = &smartctl else {
                complete = false;
                continue;
            };
            let program = smartctl.to_string_lossy().to_string();
            let target_key = format!("{}|{}", device.name, device.dtype);
            let ata = device.dtype.eq_ignore_ascii_case("ata");
            let mut collected: Option<SmartData> = None;
            let mut standby = false;
            for (path, dtype) in attempts_for(&device, &excluded) {
                let args = smartctl_args(&path, &dtype, ata, true);
                let arg_refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
                let Ok((out, _, code)) =
                    run_command_with_status(&program, &arg_refs, Duration::from_secs(15)).await
                else {
                    continue;
                };
                if let Some(parsed) = parse_smartctl(&out, &dtype) {
                    collected = Some(parsed);
                    break;
                }
                if is_standby(&out, code) {
                    standby = true;
                    // Wake a disk once per run so it is collected at least
                    // once; after that, reuse the last reading while it
                    // sleeps instead of dropping it from the hub.
                    if !self.last.contains_key(&target_key)
                        && !self.woken.contains(&target_key)
                    {
                        self.woken.insert(target_key.clone());
                        log::info!(
                            "smartctl waking device in standby for first collection device={path}"
                        );
                        let wake_args = smartctl_args(&path, &dtype, ata, false);
                        let wake_refs: Vec<&str> =
                            wake_args.iter().map(|a| a.as_str()).collect();
                        if let Ok((wake_out, _, _)) = run_command_with_status(
                            &program,
                            &wake_refs,
                            Duration::from_secs(15),
                        )
                        .await
                        {
                            if let Some(parsed) = parse_smartctl(&wake_out, &dtype) {
                                collected = Some(parsed);
                                standby = false;
                                break;
                            }
                        }
                        // The disk is awake now; remaining attempts can run.
                        standby = false;
                        continue;
                    }
                    break;
                }
            }
            match collected {
                Some(parsed) => {
                    self.last.insert(target_key, parsed.clone());
                    data.entry(parsed.serial_number.clone()).or_insert(parsed);
                }
                None => {
                    if standby {
                        if let Some(prev) = self.last.get(&target_key) {
                            data.entry(prev.serial_number.clone())
                                .or_insert_with(|| prev.clone());
                            continue;
                        }
                    }
                    complete = false;
                }
            }
        }
        let had = !data.is_empty();
        self.data = data;
        if had {
            (complete, Ok(()))
        } else {
            (false, Err("no valid SMART data found".to_string()))
        }
    }

    pub fn current_data(&self) -> BTreeMap<String, SmartData> {
        self.data.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &std::path::Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn emmc_sysfs_health() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let device = root.join("class/block/mmcblk0/device");
        write(&device.join("pre_eol_info"), "0x02\n");
        write(&device.join("life_time"), "0x03 0x0b\n");
        write(&device.join("name"), "MMC32G\n");
        write(&device.join("serial"), "0x1234abcd\n");
        write(&device.join("prv"), "0x8\n");
        write(&root.join("class/block/mmcblk0/size"), "61071360\n");
        write(
            &root.join("class/block/mmcblk0p1/device/pre_eol_info"),
            "0x01\n",
        );
        assert_eq!(scan_emmc_devices(root), vec!["/dev/mmcblk0"]);
        let (key, data) = read_emmc_smart_data(root, "/dev/mmcblk0").unwrap();
        assert_eq!(key, "0x1234abcd");
        assert_eq!(data.model_name, "MMC32G");
        assert_eq!(data.capacity, 61071360 * 512);
        assert_eq!(data.smart_status, "WARNING");
        assert_eq!(data.disk_type, "emmc");
        assert_eq!(data.attributes[0].raw_string, "0x02 (warning)");
        assert_eq!(data.attributes[1].raw_string, "0x03 (20-30% used)");
        assert_eq!(data.attributes[2].raw_string, "0x0b (>100% used)");
    }

    #[test]
    fn mdraid_sysfs_health() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let md = root.join("block/md0/md");
        write(&md.join("array_state"), "clean\n");
        write(&md.join("level"), "raid1\n");
        write(&md.join("raid_disks"), "2\n");
        write(&md.join("degraded"), "0\n");
        write(&md.join("sync_action"), "idle\n");
        write(&md.join("dev-sda1/state"), "in_sync\n");
        write(&md.join("dev-sdb1/state"), "in_sync\n");
        write(&root.join("block/md0/size"), "1953125000\n");
        assert_eq!(scan_mdraid_devices(root), vec!["/dev/md0"]);
        let (key, data) = read_mdraid_smart_data(root, "/dev/md0").unwrap();
        assert_eq!(key, "mdraid:md0");
        assert_eq!(data.model_name, "Linux MD RAID (raid1)");
        assert_eq!(data.capacity, 1953125000 * 512);
        assert_eq!(data.smart_status, "PASSED");
        assert_eq!(data.disk_type, "mdraid");
        write(&md.join("dev-sdb1/state"), "faulty\n");
        let (_, data) = read_mdraid_smart_data(root, "/dev/md0").unwrap();
        assert_eq!(data.smart_status, "FAILED");
        assert!(data
            .attributes
            .iter()
            .any(|attr| attr.name == "FaultyDisks" && attr.raw_value == 1));
    }

    #[test]
    fn configured_devices_merge_with_scan() {
        let scanned = vec![
            SmartDevice { name: "/dev/sda".into(), dtype: "ata".into(), explicit: false },
            SmartDevice { name: "/dev/sdb".into(), dtype: "scsi".into(), explicit: false },
        ];
        // Adding one RAID member keeps the scanned disks.
        let configured = parse_configured_devices("/dev/sg0:sat", ",").unwrap();
        let merged = merge_devices(scanned.clone(), configured);
        assert_eq!(merged.len(), 3);
        // A configured type replaces the scanned entry for the same path.
        let configured = parse_configured_devices("/dev/sdb:SAT", ",").unwrap();
        assert_eq!(configured[0].dtype, "sat");
        assert!(configured[0].explicit);
        let merged = merge_devices(scanned, configured);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[1].dtype, "sat");
        // No entries disables; a nameless entry is an error.
        assert!(parse_configured_devices(",,,", ",").is_err());
        assert!(parse_configured_devices(":sat", ",").is_err());
        // Bare name without slash still parses name and type.
        let configured = parse_configured_devices("sda:sat", ",").unwrap();
        assert_eq!(configured[0].name, "sda");
    }

    #[test]
    fn smart_attempts_match_go_fallbacks() {
        let excluded = HashSet::new();
        let scsi = SmartDevice { name: "/dev/sdb".into(), dtype: "scsi".into(), explicit: false };
        assert_eq!(
            attempts_for(&scsi, &excluded),
            vec![
                ("/dev/sdb".to_string(), String::new()),
                ("/dev/sdb".to_string(), "sat".to_string())
            ]
        );
        let explicit = SmartDevice { name: "/dev/sdb".into(), dtype: "scsi".into(), explicit: true };
        assert_eq!(attempts_for(&explicit, &excluded).len(), 1);
        let nvme = SmartDevice { name: "/dev/nvme0".into(), dtype: "nvme".into(), explicit: false };
        assert_eq!(
            attempts_for(&nvme, &excluded),
            vec![
                ("/dev/nvme0".to_string(), "nvme".to_string()),
                ("/dev/nvme0n1".to_string(), "nvme".to_string())
            ]
        );
        assert!(is_standby("Device is in STANDBY mode", Some(2)));
        assert!(!is_standby("Device is in STANDBY mode", Some(0)));
    }
    #[test]
    fn nvme_counter_overflow() {
        let ok: Value = serde_json::json!(12345);
        assert_eq!(nvme_counter(&ok), Some(12345));
        let big: Value = serde_json::from_str("340282366920938463463374607431768211455").unwrap();
        assert_eq!(nvme_counter(&big), None);
        let big_str = Value::String("340282366920938463463374607431768211455".into());
        assert_eq!(nvme_counter(&big_str), None);
    }
}
