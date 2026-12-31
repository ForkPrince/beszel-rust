use crate::config::get_env;
use crate::monitoring::run_command;
use crate::wire::{SmartAttribute, SmartData};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Clone, Debug, Default)]
pub struct SmartManager {
    data: BTreeMap<String, SmartData>,
    warned_missing_smartctl: bool,
}

fn smartctl_path() -> Option<std::path::PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(if cfg!(windows) { "smartctl.exe" } else { "smartctl" }))
        .find(|path| path.is_file())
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
            add(name, log.get(json_key).map(json_u64).unwrap_or(0));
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

fn parse_device_spec(spec: &str) -> (String, String) {
    let spec = spec.trim();
    if let Some((path, dtype)) = spec.split_once("::") {
        (path.trim().to_string(), dtype.trim().to_string())
    } else if let Some((path, dtype)) = spec.rsplit_once(',') {
        if !dtype.contains('/') {
            (path.trim().to_string(), dtype.trim().to_string())
        } else {
            (spec.to_string(), String::new())
        }
    } else if let Some((path, dtype)) = spec.rsplit_once(':') {
        if !dtype.contains('/') && !path.contains('/') == false {
            (path.trim().to_string(), dtype.trim().to_string())
        } else {
            (spec.to_string(), String::new())
        }
    } else {
        (spec.to_string(), String::new())
    }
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
        let sysfs_devices = scan_sysfs_smart_devices(&sysfs_root);
        if !self.warned_missing_smartctl && smartctl_path().is_none() {
            self.warned_missing_smartctl = true;
            let collecting = if sysfs_devices.is_empty() {
                "none"
            } else {
                "\"eMMC/mdraid only\""
            };
            log::info!(
                "smartctl not found. Install smartmontools or use the henrygd/beszel-agent:alpine image for SMART collecting={collecting} err=exec: \"smartctl\": executable file not found in $PATH"
            );
        }
        let mut configured = Vec::new();
        if let Some(raw) = get_env("SMART_DEVICES") {
            if raw.trim().is_empty() {
                self.data.clear();
                return (false, Err("no valid SMART data found".to_string()));
            }
            let separator = get_env("SMART_DEVICES_SEPARATOR")
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| ",".to_string());
            for entry in raw.split(&separator) {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let (path, dtype) = parse_device_spec(entry);
                configured.push((path, dtype));
            }
        }
        let mut scan_complete = true;
        let mut devices = Vec::new();
        if configured.is_empty() && smartctl_path().is_some() {
            match run_command(
                "smartctl",
                &["--scan-open", "--json"],
                Duration::from_secs(10),
            )
            .await
            {
                Ok((out, _, _)) => {
                    if let Ok(value) = serde_json::from_str::<Value>(&out) {
                        if let Some(arr) = value.get("devices").and_then(|v| v.as_array()) {
                            for dev in arr {
                                let name = json_str(dev, "name").to_string();
                                let dtype = json_str(dev, "type").to_string();
                                if name.is_empty() {
                                    continue;
                                }
                                let normalized = if dtype.is_empty() {
                                    name.clone()
                                } else {
                                    format!("{name}::{dtype}")
                                };
                                let (path, dt) = parse_device_spec(&normalized);
                                devices.push((path, dt));
                            }
                        }
                    }
                }
                Err(_) => scan_complete = false,
            }
            // If smartctl scan found nothing, try common sysfs block devices
            // that are likely SMART-capable.
            if devices.is_empty() {
                if let Ok(entries) = std::fs::read_dir("/sys/block") {
                    for e in entries.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        if name.starts_with("sd")
                            || name.starts_with("nvme")
                            || name.starts_with("hd")
                        {
                            devices.push((format!("/dev/{name}"), String::new()));
                        }
                    }
                }
            }
        } else {
            devices = configured;
        }
        for device in sysfs_devices {
            if !devices.contains(&device) {
                devices.push(device);
            }
        }

        let mut data = BTreeMap::new();
        let mut complete = scan_complete;
        let excluded: std::collections::HashSet<String> = get_env("EXCLUDE_SMART")
            .map(|v| {
                v.split(',')
                    .map(|e| e.trim().to_string())
                    .filter(|e| !e.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        for (path, dtype) in devices {
            if excluded.contains(&path) {
                continue;
            }
            if dtype == "emmc" || dtype == "mmc" || dtype == "mdraid" {
                let result = if dtype == "mdraid" {
                    read_mdraid_smart_data(&sysfs_root, &path)
                } else {
                    read_emmc_smart_data(&sysfs_root, &path)
                };
                match result {
                    Some((key, parsed)) => {
                        if !data.contains_key(&key) {
                            data.insert(key, parsed);
                        }
                    }
                    None => complete = false,
                }
                continue;
            }
            let mut args: Vec<&str> = vec!["-a", "-j", "--nocheck=standby"];
            if !dtype.is_empty() {
                args.push("-d");
                args.push(&dtype);
            }
            args.push(&path);
            let Ok((out, _, _)) = run_command("smartctl", &args, Duration::from_secs(15)).await
            else {
                complete = false;
                continue;
            };
            // smartctl may exit non-zero for bitmask warnings yet still emit valid JSON.
            match parse_smartctl(&out, &dtype) {
                Some(parsed) => {
                    let key = parsed.serial_number.clone();
                    if !data.contains_key(&key) {
                        data.insert(key, parsed);
                    }
                }
                None => complete = false,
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
}
