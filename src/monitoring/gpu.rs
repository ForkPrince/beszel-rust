//! NVIDIA GPU monitoring via `nvidia-smi` (default) or NVML
//! (`GPU_COLLECTOR=nvml`, or legacy `NVML=true`), mirroring the Go
//! agent's collectors: a background thread samples every few seconds,
//! usage/power are accumulated, and `current()` returns averages since
//! the previous call for the same cache interval.
//!
//! NVML is loaded with dlopen("libnvidia-ml.so.1") at runtime — the
//! library is injected by the NVIDIA Container Toolkit in Docker, so
//! the binary has no link-time dependency on it. The suspended-GPU
//! (runtime PM / D3cold) checks match the Go agent so polling does not
//! wake idle cards out of RTD3.

use crate::config::{get_env, round_two};
use crate::wire::GPUData;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MEBIBYTES_IN_A_MEGABYTE: f64 = 1.024; // nvidia-smi reports MiB

#[derive(Clone, Debug, Default)]
struct Accum {
    name: String,
    temperature: f64,
    memory_used: f64,
    memory_total: f64,
    usage_sum: f64,
    power_sum: f64,
    count: u64,
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    count: u64,
    usage_sum: f64,
    power_sum: f64,
}

#[derive(Default)]
struct State {
    gpus: BTreeMap<String, Accum>,
    snapshots: HashMap<u16, HashMap<String, Snapshot>>,
    last_avg: HashMap<String, GPUData>,
}

#[derive(Clone)]
pub struct GpuManager {
    state: Arc<Mutex<State>>,
}

pub struct GpuSample {
    pub id: String,
    pub name: String,
    pub temperature: f64,
    pub memory_used: f64,  // MB (already converted)
    pub memory_total: f64, // MB
    pub usage: f64,
    pub power: f64,
}

fn clean_name(raw: &str) -> String {
    let name = raw.trim().strip_prefix("NVIDIA ").unwrap_or(raw.trim());
    name.strip_suffix(" Laptop GPU").unwrap_or(name).to_string()
}

/// Parse one `nvidia-smi --query-gpu=index,name,temperature.gpu,
/// memory.used,memory.total,utilization.gpu,power.draw
/// --format=csv,noheader,nounits` line.
pub fn parse_nvidia_smi_line(line: &str) -> Option<GpuSample> {
    let fields: Vec<&str> = line.trim().split(", ").collect();
    if fields.len() < 7 {
        return None;
    }
    let parse = |s: &str| s.trim().parse::<f64>().unwrap_or(0.0);
    Some(GpuSample {
        id: fields[0].trim().to_string(),
        name: clean_name(fields[1]),
        temperature: parse(fields[2]),
        memory_used: parse(fields[3]) / MEBIBYTES_IN_A_MEGABYTE,
        memory_total: parse(fields[4]) / MEBIBYTES_IN_A_MEGABYTE,
        usage: parse(fields[5]),
        power: parse(fields[6]),
    })
}

impl GpuManager {
    /// Start the configured collector in a background thread. Returns
    /// None when GPU monitoring is skipped or no collector is available.
    pub fn start() -> Option<Self> {
        if get_env("SKIP_GPU").map(|v| v == "true").unwrap_or(false) {
            log::info!("SKIP_GPU enabled, skipping GPU monitoring");
            return None;
        }
        let manager = Self {
            state: Arc::new(Mutex::new(State::default())),
        };
        let collectors = selected_collectors();
        for collector in &collectors {
            match collector.as_str() {
                "nvml" => {
                    let m = manager.clone();
                    std::thread::spawn(move || nvml::run(m));
                    log::info!("GPU collector: nvml");
                    return Some(manager);
                }
                "nvidia-smi" => {
                    if which("nvidia-smi") {
                        let m = manager.clone();
                        std::thread::spawn(move || run_nvidia_smi(m));
                        log::info!("GPU collector: nvidia-smi");
                        return Some(manager);
                    }
                    log::warn!("GPU collector nvidia-smi requested but not found in PATH");
                }
                other => {
                    log::warn!(
                        "GPU collector '{other}' is not supported by this build (supported: nvml, nvidia-smi)"
                    );
                }
            }
        }
        log::info!("No GPU collector available - see https://beszel.dev/guide/gpu");
        None
    }

    fn record(&self, sample: GpuSample) {
        let mut state = self.state.lock().unwrap();
        let gpu = state.gpus.entry(sample.id).or_insert_with(|| Accum {
            name: sample.name.clone(),
            ..Default::default()
        });
        gpu.temperature = sample.temperature;
        if sample.memory_total > 0.0 {
            gpu.memory_used = sample.memory_used;
            gpu.memory_total = sample.memory_total;
        }
        gpu.usage_sum += sample.usage;
        gpu.power_sum += sample.power;
        gpu.count += 1;
    }

    /// Averaged GPU data since the previous call with this cache key,
    /// matching the Go agent's GetCurrentData.
    pub fn current(&self, cache_time_ms: u16) -> BTreeMap<String, GPUData> {
        let mut state = self.state.lock().unwrap();
        let name_counts: HashMap<String, usize> =
            state.gpus.values().fold(HashMap::new(), |mut acc, gpu| {
                *acc.entry(gpu.name.clone()).or_insert(0) += 1;
                acc
            });
        let gpus: Vec<(String, Accum)> = state
            .gpus
            .iter()
            .map(|(id, gpu)| (id.clone(), gpu.clone()))
            .collect();
        let prev_snapshots = state
            .snapshots
            .get(&cache_time_ms)
            .cloned()
            .unwrap_or_default();
        let mut new_snapshots = HashMap::new();
        let mut out = BTreeMap::new();
        for (id, gpu) in &gpus {
            let prev = prev_snapshots.get(id).copied().unwrap_or_default();
            let delta_count = gpu.count.saturating_sub(prev.count);
            let mut avg = if delta_count > 0 {
                GPUData {
                    name: gpu.name.clone(),
                    temperature: gpu.temperature,
                    memory_used: round_two(gpu.memory_used),
                    memory_total: round_two(gpu.memory_total),
                    usage: round_two((gpu.usage_sum - prev.usage_sum) / delta_count as f64),
                    power: round_two((gpu.power_sum - prev.power_sum) / delta_count as f64),
                    ..Default::default()
                }
            } else if let Some(last) = state.last_avg.get(id) {
                let mut last = last.clone();
                last.temperature = gpu.temperature;
                last.memory_used = round_two(gpu.memory_used);
                last.memory_total = round_two(gpu.memory_total);
                last
            } else {
                GPUData {
                    name: gpu.name.clone(),
                    temperature: gpu.temperature,
                    memory_used: round_two(gpu.memory_used),
                    memory_total: round_two(gpu.memory_total),
                    ..Default::default()
                }
            };
            if name_counts.get(&gpu.name).copied().unwrap_or(0) > 1 {
                avg.name = format!("{} {}", gpu.name, id);
            }
            new_snapshots.insert(
                id.clone(),
                Snapshot {
                    count: gpu.count,
                    usage_sum: gpu.usage_sum,
                    power_sum: gpu.power_sum,
                },
            );
            out.insert(id.clone(), avg.clone());
            state.last_avg.insert(id.clone(), avg);
        }
        state.snapshots.insert(cache_time_ms, new_snapshots);
        out
    }
}

fn which(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(program);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

fn selected_collectors() -> Vec<String> {
    if let Some(config) = get_env("GPU_COLLECTOR") {
        let list: Vec<String> = config
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            return list;
        }
    }
    // Legacy default, matching the Go agent: NVML only when NVML=true,
    // otherwise nvidia-smi.
    if get_env("NVML").map(|v| v == "true").unwrap_or(false) {
        vec!["nvml".to_string(), "nvidia-smi".to_string()]
    } else {
        vec!["nvidia-smi".to_string()]
    }
}

fn run_nvidia_smi(manager: GpuManager) {
    let mut failures = 0u32;
    loop {
        let mut valid = false;
        match std::process::Command::new("nvidia-smi")
            .args([
                "-l",
                "4",
                "--query-gpu=index,name,temperature.gpu,memory.used,memory.total,utilization.gpu,power.draw",
                "--format=csv,noheader,nounits",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    for line in BufReader::new(stdout).lines() {
                        let Ok(line) = line else { break };
                        if let Some(sample) = parse_nvidia_smi_line(&line) {
                            valid = true;
                            manager.record(sample);
                        }
                    }
                }
                let _ = child.wait();
            }
            Err(e) => log::warn!("nvidia-smi failed to start: {e}"),
        }
        if valid {
            failures = 0;
        } else {
            failures += 1;
        }
        let wait = Duration::from_secs((5u64 << failures.saturating_sub(1).min(6)).min(300));
        log::warn!("nvidia-smi stopped, restarting in {wait:?} (failures: {failures})");
        std::thread::sleep(wait);
    }
}

// ---------------------------------------------------------------------------
// NVML via dlopen
// ---------------------------------------------------------------------------

mod nvml {
    use super::{clean_name, GpuManager, GpuSample, MEBIBYTES_IN_A_MEGABYTE};
    use std::ffi::{c_char, c_int, c_uint, c_void, CString};
    use std::time::Duration;

    type NvmlReturn = c_int;
    type Device = *mut c_void;
    const SUCCESS: NvmlReturn = 0;
    const ERROR_NOT_FOUND: NvmlReturn = 6;

    #[repr(C)]
    #[derive(Default)]
    struct MemoryV1 {
        total: u64,
        free: u64,
        used: u64,
    }

    #[repr(C)]
    struct MemoryV2 {
        version: u32,
        total: u64,
        reserved: u64,
        free: u64,
        used: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Utilization {
        gpu: u32,
        memory: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Sample {
        timestamp: u64,
        value: u64,
    }

    #[repr(C)]
    struct PciInfo {
        bus_id: [c_char; 16],
        domain: u32,
        bus: u32,
        device: u32,
        pci_device_id: u32,
        pci_sub_system_id: u32,
    }

    struct Lib {
        handle: *mut c_void,
        init: unsafe extern "C" fn() -> NvmlReturn,
        shutdown: unsafe extern "C" fn() -> NvmlReturn,
        device_get_count: unsafe extern "C" fn(*mut c_uint) -> NvmlReturn,
        device_get_handle_by_index: unsafe extern "C" fn(c_uint, *mut Device) -> NvmlReturn,
        device_get_name: unsafe extern "C" fn(Device, *mut c_char, c_uint) -> NvmlReturn,
        device_get_memory_info: unsafe extern "C" fn(Device, *mut c_void) -> NvmlReturn,
        memory_v2: bool,
        device_get_utilization_rates: unsafe extern "C" fn(Device, *mut Utilization) -> NvmlReturn,
        device_get_temperature: unsafe extern "C" fn(Device, c_int, *mut c_uint) -> NvmlReturn,
        device_get_power_usage: unsafe extern "C" fn(Device, *mut c_uint) -> NvmlReturn,
        device_get_pci_info: unsafe extern "C" fn(Device, *mut PciInfo) -> NvmlReturn,
        device_get_samples: Option<
            unsafe extern "C" fn(
                Device,
                c_int,
                u64,
                *mut i32,
                *mut c_uint,
                *mut Sample,
            ) -> NvmlReturn,
        >,
    }

    // The library handle and function pointers are used from one thread.
    unsafe impl Send for Lib {}

    fn sym<T>(handle: *mut c_void, name: &str) -> Result<T, String> {
        let c_name = CString::new(name).unwrap();
        let ptr = unsafe { libc::dlsym(handle, c_name.as_ptr()) };
        if ptr.is_null() {
            return Err(format!("missing NVML symbol {name}"));
        }
        Ok(unsafe { std::mem::transmute_copy(&ptr) })
    }

    fn load() -> Result<Lib, String> {
        let name = CString::new("libnvidia-ml.so.1").unwrap();
        let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        if handle.is_null() {
            return Err("failed to load libnvidia-ml.so.1".to_string());
        }
        let (memory_v2, device_get_memory_info) = match sym::<
            unsafe extern "C" fn(Device, *mut c_void) -> NvmlReturn,
        >(
            handle, "nvmlDeviceGetMemoryInfo_v2"
        ) {
            Ok(f) => (true, f),
            Err(_) => (false, sym(handle, "nvmlDeviceGetMemoryInfo")?),
        };
        Ok(Lib {
            handle,
            init: sym(handle, "nvmlInit")?,
            shutdown: sym(handle, "nvmlShutdown")?,
            device_get_count: sym(handle, "nvmlDeviceGetCount")?,
            device_get_handle_by_index: sym(handle, "nvmlDeviceGetHandleByIndex")?,
            device_get_name: sym(handle, "nvmlDeviceGetName")?,
            device_get_memory_info,
            memory_v2,
            device_get_utilization_rates: sym(handle, "nvmlDeviceGetUtilizationRates")?,
            device_get_temperature: sym(handle, "nvmlDeviceGetTemperature")?,
            device_get_power_usage: sym(handle, "nvmlDeviceGetPowerUsage")?,
            device_get_pci_info: sym(handle, "nvmlDeviceGetPciInfo")?,
            device_get_samples: sym(handle, "nvmlDeviceGetSamples").ok(),
        })
    }

    fn is_gpu_active(bdf: &str) -> bool {
        if bdf.is_empty() {
            return true;
        }
        let status_path = format!("/sys/bus/pci/devices/{bdf}/power/runtime_status");
        if let Ok(status) = std::fs::read_to_string(&status_path) {
            let status = status.trim();
            if status != "active" && status != "resuming" {
                return false;
            }
        }
        // power_state D0 check via any drm card under the device.
        let drm_dir = format!("/sys/bus/pci/devices/{bdf}/drm");
        if let Ok(entries) = std::fs::read_dir(&drm_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("card") {
                    if let Ok(state) =
                        std::fs::read_to_string(entry.path().join("device/power_state"))
                    {
                        if state.trim() != "D0" {
                            return false;
                        }
                    }
                    break;
                }
            }
        }
        true
    }

    struct Collector {
        lib: Lib,
        devices: Vec<Device>,
        bdfs: Vec<String>,
        names: Vec<String>,
        last_sample_ts: Vec<u64>,
        last_power: Vec<f64>,
    }

    impl Collector {
        fn new() -> Result<Self, String> {
            let lib = load()?;
            let ret = unsafe { (lib.init)() };
            if ret != SUCCESS {
                return Err(format!("nvmlInit failed: {ret}"));
            }
            let mut count: c_uint = 0;
            let ret = unsafe { (lib.device_get_count)(&mut count) };
            if ret != SUCCESS {
                return Err(format!("nvmlDeviceGetCount failed: {ret}"));
            }
            let mut devices = Vec::new();
            let mut bdfs = Vec::new();
            let mut names = Vec::new();
            for i in 0..count {
                let mut device: Device = std::ptr::null_mut();
                if unsafe { (lib.device_get_handle_by_index)(i, &mut device) } != SUCCESS {
                    continue;
                }
                let mut pci = PciInfo {
                    bus_id: [0; 16],
                    domain: 0,
                    bus: 0,
                    device: 0,
                    pci_device_id: 0,
                    pci_sub_system_id: 0,
                };
                let bdf = if unsafe { (lib.device_get_pci_info)(device, &mut pci) } == SUCCESS {
                    let bytes: Vec<u8> = pci
                        .bus_id
                        .iter()
                        .take_while(|&&c| c != 0)
                        .map(|&c| c as u8)
                        .collect();
                    String::from_utf8_lossy(&bytes).to_ascii_lowercase()
                } else {
                    String::new()
                };
                let mut name_buf = [0 as c_char; 64];
                let name = if unsafe { (lib.device_get_name)(device, name_buf.as_mut_ptr(), 64) }
                    == SUCCESS
                {
                    let bytes: Vec<u8> = name_buf
                        .iter()
                        .take_while(|&&c| c != 0)
                        .map(|&c| c as u8)
                        .collect();
                    clean_name(&String::from_utf8_lossy(&bytes))
                } else {
                    String::new()
                };
                devices.push(device);
                bdfs.push(bdf);
                names.push(name);
            }
            let n = devices.len();
            Ok(Self {
                lib,
                devices,
                bdfs,
                names,
                last_sample_ts: vec![0; n],
                last_power: vec![0.0; n],
            })
        }

        fn power_from_samples(&mut self, i: usize, device: Device) -> f64 {
            let Some(get_samples) = self.lib.device_get_samples else {
                return 0.0;
            };
            let mut val_type: i32 = 0;
            let mut count: c_uint = 0;
            // First call with a null buffer returns the sample count.
            let ret = unsafe {
                get_samples(
                    device,
                    0, // NVML_TOTAL_POWER_SAMPLES
                    self.last_sample_ts[i],
                    &mut val_type,
                    &mut count,
                    std::ptr::null_mut(),
                )
            };
            if ret != SUCCESS || count == 0 {
                if ret != ERROR_NOT_FOUND {
                    log::debug!("NVML: power samples unavailable: {ret}");
                }
                return self.last_power[i];
            }
            let mut samples = vec![Sample::default(); count as usize];
            let ret = unsafe {
                get_samples(
                    device,
                    0,
                    self.last_sample_ts[i],
                    &mut val_type,
                    &mut count,
                    samples.as_mut_ptr(),
                )
            };
            if ret != SUCCESS || count == 0 {
                return self.last_power[i];
            }
            let mut sum = 0.0;
            let mut n = 0;
            for sample in &samples[..count as usize] {
                if let Some(v) = sample_to_float(val_type, sample.value) {
                    sum += v;
                    n += 1;
                    if sample.timestamp > self.last_sample_ts[i] {
                        self.last_sample_ts[i] = sample.timestamp;
                    }
                }
            }
            if n > 0 {
                self.last_power[i] = sum / n as f64 / 1000.0; // mW -> W
            }
            self.last_power[i]
        }

        fn collect(&mut self, manager: &GpuManager) {
            for i in 0..self.devices.len() {
                let device = self.devices[i];
                if !is_gpu_active(&self.bdfs[i]) {
                    log::debug!("NVML: GPU suspended, skipping {}", self.bdfs[i]);
                    continue;
                }
                let mut utilization = Utilization::default();
                if unsafe { (self.lib.device_get_utilization_rates)(device, &mut utilization) }
                    != SUCCESS
                {
                    log::debug!("NVML: utilization failed (GPU likely suspended)");
                    continue;
                }
                let mut temp: c_uint = 0;
                unsafe { (self.lib.device_get_temperature)(device, 0, &mut temp) };

                // Only poll memory while active to avoid leaving D3cold.
                let (mut mem_used, mut mem_total) = (0.0, 0.0);
                if utilization.gpu > 0 {
                    let (used, total) = if self.lib.memory_v2 {
                        let mut memory = MemoryV2 {
                            version: 0x0200_0028, // (2 << 24) | 40 bytes
                            total: 0,
                            reserved: 0,
                            free: 0,
                            used: 0,
                        };
                        let ret = unsafe {
                            (self.lib.device_get_memory_info)(
                                device,
                                &mut memory as *mut MemoryV2 as *mut c_void,
                            )
                        };
                        if ret == SUCCESS {
                            (memory.used, memory.total)
                        } else {
                            (0, 0)
                        }
                    } else {
                        let mut memory = MemoryV1::default();
                        let ret = unsafe {
                            (self.lib.device_get_memory_info)(
                                device,
                                &mut memory as *mut MemoryV1 as *mut c_void,
                            )
                        };
                        if ret == SUCCESS {
                            (memory.used, memory.total)
                        } else {
                            (0, 0)
                        }
                    };
                    if total > 0 {
                        mem_used = used as f64 / 1024.0 / 1024.0 / MEBIBYTES_IN_A_MEGABYTE;
                        mem_total = total as f64 / 1024.0 / 1024.0 / MEBIBYTES_IN_A_MEGABYTE;
                    }
                }

                let mut power_mw: c_uint = 0;
                let power = if unsafe { (self.lib.device_get_power_usage)(device, &mut power_mw) }
                    == SUCCESS
                {
                    power_mw as f64 / 1000.0
                } else {
                    self.power_from_samples(i, device)
                };

                manager.record(GpuSample {
                    id: i.to_string(),
                    name: self.names[i].clone(),
                    temperature: temp as f64,
                    memory_used: mem_used,
                    memory_total: mem_total,
                    usage: utilization.gpu as f64,
                    power,
                });
            }
        }
    }

    fn sample_to_float(val_type: i32, raw: u64) -> Option<f64> {
        match val_type {
            0 => Some(f64::from_bits(raw)),
            1 => Some(raw as u32 as f64),
            2 | 3 => Some(raw as f64),
            4 => Some(raw as i64 as f64),
            5 => Some(raw as u32 as i32 as f64),
            6 => Some(raw as u16 as f64),
            _ => None,
        }
    }

    pub fn run(manager: GpuManager) {
        let mut failures = 0u32;
        loop {
            match Collector::new() {
                Ok(mut collector) => {
                    log::info!("NVML: monitoring {} GPU(s)", collector.devices.len());
                    loop {
                        collector.collect(&manager);
                        std::thread::sleep(Duration::from_secs(3));
                    }
                }
                Err(e) => {
                    failures += 1;
                    let wait =
                        Duration::from_secs((5u64 << failures.saturating_sub(1).min(6)).min(300));
                    log::warn!("NVML collector unavailable ({e}), retrying in {wait:?}");
                    std::thread::sleep(wait);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvidia_smi_line() {
        let sample =
            parse_nvidia_smi_line("0, NVIDIA GeForce RTX 4060 Ti, 42, 1024, 16384, 37, 85.5")
                .unwrap();
        assert_eq!(sample.id, "0");
        assert_eq!(sample.name, "GeForce RTX 4060 Ti");
        assert_eq!(sample.temperature, 42.0);
        assert!((sample.memory_used - 1000.0).abs() < 0.01);
        assert!((sample.memory_total - 16000.0).abs() < 0.01);
        assert_eq!(sample.usage, 37.0);
        assert_eq!(sample.power, 85.5);
    }

    #[test]
    fn rejects_garbage_lines() {
        assert!(parse_nvidia_smi_line("").is_none());
        assert!(parse_nvidia_smi_line("No devices were found").is_none());
    }

    #[test]
    fn averages_since_last_call() {
        let manager = GpuManager {
            state: Arc::new(Mutex::new(State::default())),
        };
        for usage in [10.0, 20.0, 60.0] {
            manager.record(GpuSample {
                id: "0".into(),
                name: "RTX".into(),
                temperature: 50.0,
                memory_used: 100.0,
                memory_total: 1000.0,
                usage,
                power: usage / 2.0,
            });
        }
        let data = manager.current(60_000);
        assert_eq!(data["0"].usage, 30.0);
        assert_eq!(data["0"].power, 15.0);
        // No new samples: last average is returned again.
        let data = manager.current(60_000);
        assert_eq!(data["0"].usage, 30.0);
    }
}
