use crate::config::{get_env, round_two};
use crate::monitoring::NameFilter;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

fn scale_temperature(temp: f64) -> f64 {
    if temp > 1.0 {
        return temp;
    }
    let scaled100 = temp * 100.0;
    let scaled1000 = temp * 1000.0;
    if (15.0..=95.0).contains(&scaled100) {
        scaled100
    } else if (15.0..=95.0).contains(&scaled1000) {
        scaled1000
    } else {
        scaled100
    }
}

/// Temperature keys exactly as the Go agent (gopsutil) reports them: the
/// chip name as-is, plus "_" and the label lowercased with spaces as
/// underscores when a label exists, e.g. "coretemp_package_id_0",
/// "nvme_composite". An unlabeled sensor is just the chip name
/// ("acpitz", not "acpitz_temp1"); duplicates are disambiguated by the
/// caller with the global reading index, like Go. Without this the hub
/// sees the Rust agent's sensors as different series from the Go agent's.
fn temperature_key(chip: &str, label: &str) -> String {
    let label = label.trim().to_lowercase().replace(' ', "_");
    if label.is_empty() {
        chip.trim().to_string()
    } else {
        format!("{}_{label}", chip.trim())
    }
}

/// Fan keys exactly as the Go agent reports them: chip name plus "_" and
/// the label as-is (no lowercasing or underscore conversion), or the
/// fanN base name when there is no label, e.g. "nct6798_CPU Fan".
fn fan_key(chip: &str, label: &str, base: &str) -> String {
    let label = label.trim();
    if label.is_empty() {
        format!("{chip}_{base}")
    } else {
        format!("{chip}_{label}")
    }
}

fn is_gpu_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    ["xe", "i915", "amdgpu", "radeon", "nvidia", "nouveau"]
        .iter()
        .any(|chip| k == *chip || k.starts_with(&format!("{chip}_")))
}

fn is_gpu_chip(chip: &str) -> bool {
    let c = chip.trim().to_ascii_lowercase();
    matches!(
        c.as_str(),
        "xe" | "i915" | "amdgpu" | "radeon" | "nvidia" | "nouveau"
    )
}

fn read_trim_lossy(path: &Path) -> String {
    fs::read(path)
        .map(|bytes| {
            String::from_utf8_lossy(&bytes)
                .chars()
                .filter(|c| *c != '\u{fffd}')
                .collect::<String>()
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn read_trim(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn sys_root() -> PathBuf {
    // Go/gopsutil order: SYS_SENSORS override, then HOST_SYS, then /sys.
    if let Some(v) = get_env("SYS_SENSORS").filter(|v| !v.is_empty()) {
        return PathBuf::from(v);
    }
    crate::config::sys_root()
}

#[derive(Clone, Debug, Default)]
pub struct SensorResult {
    pub temperatures: BTreeMap<String, f64>,
    pub fans: BTreeMap<String, u16>,
    pub dashboard_temp: f64,
    pub battery: [u8; 2],
    pub batteries: BTreeMap<String, u8>,
}

#[derive(Clone, Debug)]
struct TempReading {
    key: String,
    value: f64,
}

fn discover_temperatures(root: &Path) -> Vec<(String, PathBuf)> {
    // gopsutil order: hwmon*/temp*_input, else hwmon*/device/temp*_input
    // (CentOS intermediate device dir), else thermal zones (Raspberry Pi
    // and other boards without hwmon), keyed by zone type as-is.
    for device_subdir in [false, true] {
        let readings = discover_hwmon_temperatures(root, device_subdir);
        if !readings.is_empty() {
            return readings;
        }
    }
    discover_thermal_zones(root)
}

fn discover_hwmon_temperatures(root: &Path, device_subdir: bool) -> Vec<(String, PathBuf)> {
    let hwmon_dir = root.join("class/hwmon");
    let mut readings = Vec::new();
    let Ok(entries) = fs::read_dir(&hwmon_dir) else {
        return readings;
    };
    let mut chips: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    chips.sort();
    for chip_dir in chips {
        let sensor_dir = if device_subdir {
            chip_dir.join("device")
        } else {
            chip_dir.clone()
        };
        let Ok(files) = fs::read_dir(&sensor_dir) else {
            continue;
        };
        let mut inputs: Vec<PathBuf> = files
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("temp") && n.ends_with("_input"))
                    .unwrap_or(false)
            })
            .collect();
        inputs.sort();
        for input in inputs {
            let Some(fname) = input.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // gopsutil skips a sensor whose chip name file cannot be read.
            let Ok(chip_name) = fs::read_to_string(sensor_dir.join("name")) else {
                continue;
            };
            let base = fname.trim_end_matches("_input");
            let label = read_trim(&sensor_dir.join(format!("{base}_label")));
            readings.push((temperature_key(&chip_name, &label), input));
        }
    }
    readings
}

fn discover_thermal_zones(root: &Path) -> Vec<(String, PathBuf)> {
    let thermal_dir = root.join("class/thermal");
    let mut readings = Vec::new();
    let Ok(entries) = fs::read_dir(&thermal_dir) else {
        return readings;
    };
    let mut zones: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("thermal_zone"))
                .unwrap_or(false)
        })
        .collect();
    zones.sort();
    for zone in zones {
        let zone_type = read_trim(&zone.join("type"));
        if zone_type.is_empty() {
            continue;
        }
        readings.push((zone_type, zone.join("temp")));
    }
    readings
}

fn read_temperatures_from(list: &[(String, PathBuf)]) -> Vec<TempReading> {
    let mut readings = Vec::with_capacity(list.len());
    for (key, input) in list {
        let Ok(raw) = fs::read_to_string(input) else {
            continue;
        };
        let Ok(mut value) = raw.trim().parse::<f64>() else {
            continue;
        };
        value /= 1000.0;
        if value > 0.0 && value < 1.0 {
            value = scale_temperature(value);
        }
        readings.push(TempReading {
            key: key.clone(),
            value,
        });
    }
    readings
}

fn discover_fans(root: &Path) -> Vec<(String, String, PathBuf)> {
    let hwmon_dir = root.join("class/hwmon");
    let Ok(entries) = fs::read_dir(&hwmon_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut chips: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    chips.sort();
    for chip_dir in chips {
        let mut sensor_dir = chip_dir.clone();
        let glob_inputs = |dir: &Path| -> Vec<PathBuf> {
            let mut v = Vec::new();
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if let Some(n) = p.file_name().and_then(|n| n.to_str()) {
                        if n.starts_with("fan") && n.ends_with("_input") {
                            v.push(p);
                        }
                    }
                }
            }
            v.sort();
            v
        };
        let mut inputs = glob_inputs(&sensor_dir);
        if inputs.is_empty() {
            let device = chip_dir.join("device");
            let di = glob_inputs(&device);
            if !di.is_empty() {
                sensor_dir = device;
                inputs = di;
            }
        }
        let mut chip_name = read_trim(&sensor_dir.join("name"));
        if chip_name.is_empty() {
            chip_name = read_trim(&chip_dir.join("name"));
        }
        if chip_name.is_empty() {
            chip_name = chip_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
        }
        for input in inputs {
            let Some(fname) = input.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let base = fname.trim_end_matches("_input");
            let label = read_trim(&sensor_dir.join(format!("{base}_label")));
            let key = fan_key(&chip_name, &label, base);
            out.push((key, chip_name.clone(), input));
        }
    }
    out
}

fn read_fans_from(list: &[(String, String, PathBuf)]) -> Vec<(String, String, u16)> {
    let mut out = Vec::with_capacity(list.len());
    for (key, chip, input) in list {
        if let Ok(raw) = fs::read_to_string(input) {
            if let Ok(rpm) = raw.trim().parse::<u64>() {
                out.push((key.clone(), chip.clone(), rpm.min(u16::MAX as u64) as u16));
            }
        }
    }
    out
}

fn parse_battery_state(status: &str) -> u8 {
    match status.trim() {
        "Empty" => 1,
        "Full" => 2,
        "Charging" => 3,
        "Discharging" => 4,
        "Not charging" => 5,
        _ => 0,
    }
}

#[derive(Clone, Debug)]
struct BatteryDevice {
    name: String,
    percent: u8,
    state: u8,
    full_capacity: Option<u64>,
    system: bool,
}

fn collect_batteries() -> (BTreeMap<String, u8>, [u8; 2]) {
    let mut devices = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
        return (BTreeMap::new(), [0, 0]);
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for path in dirs {
        if read_trim(&path.join("type")) != "Battery" {
            continue;
        }
        let cap_str = read_trim(&path.join("capacity"));
        let Ok(cap) = cap_str.parse::<i64>() else {
            continue;
        };
        let cap = cap.clamp(0, 100) as u8;
        // Firmware names may contain invalid UTF-8/control bytes;
        // Go strips invalid UTF-8 instead of dropping the name.
        let mut name = read_trim_lossy(&path.join("model_name"));
        if name.is_empty() {
            name = read_trim_lossy(&path.join("model"));
        }
        if name.is_empty() {
            name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
        }
        let state = parse_battery_state(&read_trim(&path.join("status")));
        let scope = read_trim(&path.join("scope"));
        let mut full_capacity = None;
        for fname in ["charge_full", "energy_full"] {
            if let Ok(v) = read_trim(&path.join(fname)).parse::<u64>() {
                if v > 0 {
                    full_capacity = Some(v);
                    break;
                }
            }
        }
        devices.push(BatteryDevice {
            name,
            percent: cap,
            state,
            full_capacity,
            system: scope != "Device",
        });
    }
    if devices.is_empty() {
        return (BTreeMap::new(), [0, 0]);
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (i, d) in devices.iter_mut().enumerate() {
        let mut name: String = d
            .name
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string();
        if name.is_empty() {
            name = format!("Battery {}", i + 1);
        }
        let c = counts.entry(name.clone()).or_insert(0);
        *c += 1;
        if *c > 1 {
            name = format!("{name} ({})", *c);
        }
        d.name = name;
    }
    let mut map = BTreeMap::new();
    for d in &devices {
        map.insert(d.name.clone(), d.percent);
    }
    let mut ordered = devices.clone();
    ordered.sort_by(|a, b| {
        b.full_capacity
            .is_some()
            .cmp(&a.full_capacity.is_some())
            .then_with(|| b.full_capacity.cmp(&a.full_capacity))
            .then_with(|| b.system.cmp(&a.system))
            .then_with(|| a.name.cmp(&b.name))
    });
    let primary = &ordered[0];
    (map, [primary.percent, primary.state])
}

pub struct SensorCollector {
    sensors_filter: NameFilter,
    skip_collection: bool,
    primary_sensor: String,
    skip_gpu: bool,
    skip_fans: bool,
    fan_filter: NameFilter,
    timeout: std::time::Duration,
    first_run: std::sync::atomic::AtomicBool,
    temps_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    fans_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    // hwmon discovery (keys + paths) cached for 60s; values read fresh.
    discovery: std::sync::Mutex<
        Option<(
            std::time::Instant,
            std::sync::Arc<Vec<(String, PathBuf)>>,
            std::sync::Arc<Vec<(String, String, PathBuf)>>,
        )>,
    >,
}

/// Run a sensor read with a timeout and an in-flight guard, like Go: a
/// sysfs read blocked in the kernel cannot be cancelled, so the guard
/// stays set until it returns and later polls skip instead of stacking
/// another blocked thread on every poll.
fn read_with_timeout<T: Send + 'static>(
    in_flight: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    timeout: std::time::Duration,
    read: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    use std::sync::atomic::Ordering;
    if in_flight.swap(true, Ordering::SeqCst) {
        return None;
    }
    let guard = in_flight.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = read();
        guard.store(false, Ordering::SeqCst);
        let _ = tx.send(result);
    });
    rx.recv_timeout(timeout).ok()
}

impl SensorCollector {
    pub fn new() -> Self {
        let (sensors_env, sensors_set) = match get_env("SENSORS") {
            Some(v) => (v, true),
            None => (String::new(), false),
        };
        let (fan_env, fan_set) = match get_env("FAN_SENSORS") {
            Some(v) => (v, true),
            None => (String::new(), false),
        };
        Self {
            sensors_filter: NameFilter::parse(&sensors_env),
            skip_collection: sensors_set && sensors_env.is_empty(),
            // Exact match against the reported key, like Go: no
            // normalization of the configured name.
            primary_sensor: get_env("PRIMARY_SENSOR").unwrap_or_default(),
            skip_gpu: get_env("SKIP_GPU").map(|v| v == "true").unwrap_or(false),
            skip_fans: fan_set && fan_env.is_empty(),
            fan_filter: NameFilter::parse(&fan_env),
            // Go bounds sensor reads at 2s by default (SENSORS_TIMEOUT
            // overrides); a blocking hwmon driver must not hang collection.
            timeout: match get_env("SENSORS_TIMEOUT") {
                Some(value) if !value.is_empty() => {
                    crate::config::parse_duration(&value).unwrap_or_else(|| {
                        log::warn!("Invalid SENSORS_TIMEOUT value={value}");
                        std::time::Duration::from_secs(2)
                    })
                }
                _ => std::time::Duration::from_secs(2),
            },
            first_run: std::sync::atomic::AtomicBool::new(true),
            temps_in_flight: Default::default(),
            fans_in_flight: Default::default(),
            discovery: std::sync::Mutex::new(None),
        }
    }

    pub fn primary_sensor(&self) -> &str {
        &self.primary_sensor
    }

    fn temp_timeout(&self) -> std::time::Duration {
        // Longer timeout on the first run to allow for initialization.
        if self
            .first_run
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            std::time::Duration::from_secs(10)
        } else {
            self.timeout
        }
    }

    fn discovery(
        &self,
    ) -> (
        std::sync::Arc<Vec<(String, PathBuf)>>,
        std::sync::Arc<Vec<(String, String, PathBuf)>>,
    ) {
        let mut guard = self.discovery.lock().unwrap();
        let stale = guard
            .as_ref()
            .map(|(at, _, _)| at.elapsed() >= std::time::Duration::from_secs(60))
            .unwrap_or(true);
        if stale {
            let root = sys_root();
            *guard = Some((
                std::time::Instant::now(),
                std::sync::Arc::new(discover_temperatures(&root)),
                std::sync::Arc::new(discover_fans(&root)),
            ));
        }
        let (_, temps, fans) = guard.as_ref().unwrap();
        (temps.clone(), fans.clone())
    }

    pub fn collect(&self) -> SensorResult {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let mut result = SensorResult::default();
            if !self.skip_collection {
                let timeout = self.temp_timeout();
                let temperatures = read_with_timeout(&self.temps_in_flight, timeout, || {
                    crate::monitoring::platform::temperatures()
                })
                .unwrap_or_default();
                for (name, value) in temperatures {
                    if !self.sensors_filter.allows(&name) {
                        continue;
                    }
                    if self.skip_gpu && is_gpu_key(&name) {
                        continue;
                    }
                    if self.primary_sensor.is_empty() {
                        result.dashboard_temp = result.dashboard_temp.max(value);
                    } else if self.primary_sensor == name {
                        result.dashboard_temp = value;
                    }
                    result.temperatures.insert(name, value);
                }
            }
            let (batteries, battery) = crate::monitoring::platform::battery();
            result.battery = battery;
            result.batteries = batteries;
            return result;
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
        let mut result = SensorResult::default();
        let (temp_list, fan_list) = self.discovery();
        if !self.skip_collection {
            let timeout = self.temp_timeout();
            let readings = read_with_timeout(&self.temps_in_flight, timeout, move || {
                read_temperatures_from(&temp_list)
            })
            .unwrap_or_else(|| {
                log::warn!("Error updating temperatures: sensor read timed out");
                Vec::new()
            });
            let mut claimed: HashSet<String> = HashSet::new();
            for (i, reading) in readings.into_iter().enumerate() {
                let mut name = reading.key;
                if claimed.contains(&name) {
                    name = format!("{name}_{i}");
                }
                claimed.insert(name.clone());
                if reading.value <= 0.0 || reading.value >= 200.0 {
                    continue;
                }
                if !self.sensors_filter.allows(&name) {
                    continue;
                }
                if self.skip_gpu && is_gpu_key(&name) {
                    continue;
                }
                if self.primary_sensor.is_empty() {
                    result.dashboard_temp = result.dashboard_temp.max(reading.value);
                } else if self.primary_sensor == name {
                    result.dashboard_temp = reading.value;
                }
                result.temperatures.insert(name, round_two(reading.value));
            }
        }
        if !self.skip_fans {
            // Filter before reading: each fan*_input read can wake an
            // idle GPU, like Go.
            let wanted: Vec<(String, String, PathBuf)> = fan_list
                .iter()
                .filter(|(key, chip, _)| {
                    !(self.skip_gpu && is_gpu_chip(chip)) && self.fan_filter.allows(key)
                })
                .cloned()
                .collect();
            let fans = read_with_timeout(&self.fans_in_flight, self.timeout, move || {
                read_fans_from(&wanted)
            })
            .unwrap_or_default();
            for (key, _chip, rpm) in fans {
                result.fans.insert(key, rpm);
            }
        }
        let (batteries, battery) = collect_batteries();
        result.battery = battery;
        result.batteries = batteries;
        result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{discover_temperatures, fan_key, read_fans_from, temperature_key};

    #[test]
    fn temperature_keys_match_go_agent() {
        assert_eq!(
            temperature_key("coretemp", "Package id 0"),
            "coretemp_package_id_0"
        );
        assert_eq!(temperature_key("nvme", "Composite"), "nvme_composite");
        assert_eq!(temperature_key("coretemp", "Core 3"), "coretemp_core_3");
        // Unlabeled: chip name only, no _tempN suffix.
        assert_eq!(temperature_key("acpitz", ""), "acpitz");
        assert_eq!(temperature_key("iwlwifi_1", ""), "iwlwifi_1");
        // Chip name case is preserved; only the label is lowercased.
        assert_eq!(temperature_key("BAT0", "CPU Temp"), "BAT0_cpu_temp");
        // Label whitespace-only counts as unlabeled.
        assert_eq!(temperature_key("k10temp", "  "), "k10temp");
    }

    #[test]
    fn fan_keys_match_go_agent() {
        // Fan labels are kept as-is in Go: no lowercasing/underscores.
        assert_eq!(fan_key("nct6798", "CPU Fan", "fan1"), "nct6798_CPU Fan");
        assert_eq!(fan_key("nct6798", "", "fan2"), "nct6798_fan2");
        assert_eq!(fan_key("thinkpad", "Fan", "fan1"), "thinkpad_Fan");
    }

    #[test]
    fn thermal_zone_fallback_without_hwmon() {
        let dir = std::env::temp_dir().join(format!("beszel-thermal-test-{}", std::process::id()));
        let zone = dir.join("class/thermal/thermal_zone0");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("type"), "cpu_thermal\n").unwrap();
        std::fs::write(zone.join("temp"), "45000\n").unwrap();
        let readings = discover_temperatures(&dir);
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].0, "cpu_thermal");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hwmon_device_subdir_fallback() {
        let dir = std::env::temp_dir().join(format!("beszel-hwmon-test-{}", std::process::id()));
        let device = dir.join("class/hwmon/hwmon0/device");
        std::fs::create_dir_all(&device).unwrap();
        std::fs::write(device.join("name"), "coretemp\n").unwrap();
        std::fs::write(device.join("temp1_input"), "50000\n").unwrap();
        std::fs::write(device.join("temp1_label"), "Package id 0\n").unwrap();
        std::fs::write(device.join("temp2_input"), "48000\n").unwrap();
        let readings = discover_temperatures(&dir);
        let keys: Vec<&str> = readings.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["coretemp_package_id_0", "coretemp"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fan_speed_capped_at_u16_max() {
        let dir = std::env::temp_dir().join(format!("beszel-fan-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fast = dir.join("fan1_input");
        let normal = dir.join("fan2_input");
        std::fs::write(&fast, "70000\n").unwrap();
        std::fs::write(&normal, "1200\n").unwrap();
        let list = vec![
            ("chip_fan1".to_string(), "chip".to_string(), fast),
            ("chip_fan2".to_string(), "chip".to_string(), normal),
        ];
        let fans = read_fans_from(&list);
        assert_eq!(fans[0].2, u16::MAX);
        assert_eq!(fans[1].2, 1200);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
