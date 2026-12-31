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
        .map(|dir| dir.join("smartctl"))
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

impl SmartManager {
    pub async fn refresh(&mut self) -> (bool, Result<(), String>) {
        if !self.warned_missing_smartctl && smartctl_path().is_none() {
            self.warned_missing_smartctl = true;
            log::info!(
                "smartctl not found. Install smartmontools or use the henrygd/beszel-agent:alpine image for SMART collecting=none err=exec: \"smartctl\": executable file not found in $PATH"
            );
        }
        let mut configured = Vec::new();
        if let Some(raw) = get_env("SMART_DEVICES") {
            if raw.trim().is_empty() {
                self.data.clear();
                return (true, Ok(()));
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
        if configured.is_empty() {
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
