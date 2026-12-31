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

use crate::config::{bytes_to_megabytes, get_env, round_two};
use crate::wire::GPUData;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, Default)]
struct Accum {
    name: String,
    temperature: f64,
    memory_used: f64,
    memory_total: f64,
    usage_sum: f64,
    power_sum: f64,
    power_pkg_sum: f64,
    engines_sum: std::collections::BTreeMap<String, f64>,
    count: u64,
}

#[derive(Clone, Default)]
struct Snapshot {
    count: u64,
    usage_sum: f64,
    power_sum: f64,
    power_pkg_sum: f64,
    engines_sum: std::collections::BTreeMap<String, f64>,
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
    pub power_pkg: f64,
    pub engines: std::collections::BTreeMap<String, f64>,
}

impl Default for GpuSample {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            temperature: 0.0,
            memory_used: 0.0,
            memory_total: 0.0,
            usage: 0.0,
            power: 0.0,
            power_pkg: 0.0,
            engines: Default::default(),
        }
    }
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
        memory_used: parse(fields[3]),
        memory_total: parse(fields[4]),
        usage: parse(fields[5]),
        power: parse(fields[6]),
        ..Default::default()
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
        // Jetson devices always use tegrastats, ignoring GPU_COLLECTOR.
        let collectors = if which("tegrastats") {
            vec!["tegrastats".to_string()]
        } else {
            selected_collectors()
        };
        let started = manager.start_collectors(&collectors);
        if started == 0 {
            log::info!("No GPU collector available - see https://beszel.dev/guide/gpu");
            return None;
        }
        Some(manager)
    }

    /// Start collectors in priority order, one per vendor group, like
    /// Go startCollectorsByPriority. NVML init failure falls through
    /// to the next collector; nvtop is exclusive (skipped when other
    /// collectors are selected, remaining collectors only start if
    /// nvtop fails).
    fn start_collectors(&self, collectors: &[String]) -> usize {
        let mut started = 0;
        let mut started_groups: Vec<&str> = Vec::new();
        for (i, collector) in collectors.iter().enumerate() {
            if collector == "nvtop" {
                if !started_groups.is_empty() {
                    log::warn!("Skipping nvtop because other collectors are selected");
                    continue;
                }
                if !which("nvtop") {
                    log::warn!("GPU collector 'nvtop' unavailable or unsupported");
                    continue;
                }
                let remaining: Vec<String> = collectors[i + 1..].to_vec();
                let m = self.clone();
                let fallback_manager = self.clone();
                std::thread::spawn(move || {
                    run_nvtop(m, Some(Box::new(move || {
                        fallback_manager.start_collectors(&remaining);
                    })))
                });
                log::info!("GPU collector: nvtop");
                return started + 1;
            }
            let group = match collector.as_str() {
                "nvml" | "nvidia-smi" => "nvidia",
                "rocm-smi" | "amd_sysfs" => "amd",
                "intel_gpu_top" | "intel_sysfs" => "intel",
                _ => "",
            };
            if !group.is_empty() && started_groups.contains(&group) {
                continue;
            }
            let m = self.clone();
            let ok = match collector.as_str() {
                "nvml" => nvml::try_start(m),
                "nvidia-smi" if which("nvidia-smi") => {
                    std::thread::spawn(move || run_nvidia_smi(m));
                    true
                }
                "rocm-smi" if which("rocm-smi") => {
                    std::thread::spawn(move || run_rocm_smi(m));
                    true
                }
                "amd_sysfs" if !amd_cards().is_empty() => {
                    std::thread::spawn(move || run_amd_sysfs(m));
                    true
                }
                "intel_gpu_top" if which("intel_gpu_top") => {
                    std::thread::spawn(move || run_intel_gpu_top(m));
                    true
                }
                "intel_sysfs" if !intel_cards().is_empty() => {
                    std::thread::spawn(move || run_intel_sysfs(m));
                    true
                }
                "tegrastats" if which("tegrastats") => {
                    std::thread::spawn(move || run_tegrastats(m));
                    true
                }
                other => {
                    log::warn!("GPU collector '{other}' unavailable or unsupported");
                    false
                }
            };
            if ok {
                log::info!("GPU collector: {collector}");
                started += 1;
                if !group.is_empty() {
                    started_groups.push(group);
                }
            }
        }
        started
    }

    /// Zero instantaneous values for a suspended GPU, like Go, so
    /// stale temperature/memory are not reported while it sleeps.
    fn zero_instant(&self, id: &str, name: &str) {
        let mut state = self.state.lock().unwrap();
        let gpu = state.gpus.entry(id.to_string()).or_insert_with(|| Accum {
            name: name.to_string(),
            ..Default::default()
        });
        gpu.temperature = 0.0;
        gpu.memory_used = 0.0;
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
        gpu.power_pkg_sum += sample.power_pkg;
        for (name, value) in &sample.engines {
            *gpu.engines_sum.entry(name.clone()).or_insert(0.0) += value;
        }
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
            let prev = prev_snapshots.get(id).cloned().unwrap_or_default();
            let delta_count = gpu.count.saturating_sub(prev.count);
            let mut avg = if delta_count > 0 {
                GPUData {
                    name: gpu.name.clone(),
                    temperature: round_two(gpu.temperature),
                    memory_used: round_two(gpu.memory_used),
                    memory_total: round_two(gpu.memory_total),
                    usage: round_two((gpu.usage_sum - prev.usage_sum) / delta_count as f64),
                    power: round_two((gpu.power_sum - prev.power_sum) / delta_count as f64),
                    power_pkg: round_two(
                        (gpu.power_pkg_sum - prev.power_pkg_sum) / delta_count as f64,
                    ),
                    engines: gpu
                        .engines_sum
                        .iter()
                        .map(|(name, sum)| {
                            let prev_sum = prev.engines_sum.get(name).copied().unwrap_or(0.0);
                            (
                                name.clone(),
                                round_two((sum - prev_sum) / delta_count as f64),
                            )
                        })
                        .collect(),
                    ..Default::default()
                }
            } else if let Some(last) = state.last_avg.get(id) {
                let mut last = last.clone();
                last.temperature = round_two(gpu.temperature);
                last.memory_used = round_two(gpu.memory_used);
                last.memory_total = round_two(gpu.memory_total);
                last
            } else {
                GPUData {
                    name: gpu.name.clone(),
                    temperature: round_two(gpu.temperature),
                    memory_used: round_two(gpu.memory_used),
                    memory_total: round_two(gpu.memory_total),
                    ..Default::default()
                }
            };
            if delta_count > 0 {
                // Usage is the busiest of overall utilization and any
                // engine (Intel engines, nvtop media engines), like Go.
                let busiest_engine = avg
                    .engines
                    .values()
                    .copied()
                    .fold(0.0f64, f64::max);
                avg.usage = round_two(avg.usage.max(busiest_engine));
            }
            if name_counts.get(&gpu.name).copied().unwrap_or(0) > 1 {
                avg.name = format!("{} {}", gpu.name, id);
            }
            new_snapshots.insert(
                id.clone(),
                Snapshot {
                    count: gpu.count,
                    usage_sum: gpu.usage_sum,
                    power_sum: gpu.power_sum,
                    power_pkg_sum: gpu.power_pkg_sum,
                    engines_sum: gpu.engines_sum.clone(),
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
                if is_executable_file(&candidate) {
                    return true;
                }
                cfg!(windows) && is_executable_file(&dir.join(format!("{program}.exe")))
            })
        })
        .unwrap_or(false)
}

fn is_executable_file(path: &std::path::Path) -> bool {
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
    // Legacy auto-detection, matching the Go agent's priority order.
    let mut list = Vec::new();
    if which("nvidia-smi") {
        if get_env("NVML").map(|v| v == "true").unwrap_or(false) {
            list.push("nvml".to_string());
        }
        list.push("nvidia-smi".to_string());
    }
    if which("rocm-smi") {
        if get_env("AMD_SYSFS").map(|v| v == "true").unwrap_or(false) {
            list.push("amd_sysfs".to_string());
        } else {
            list.push("rocm-smi".to_string());
        }
    } else if !amd_cards().is_empty() {
        list.push("amd_sysfs".to_string());
    }
    if which("intel_gpu_top") && xe_device_path().is_none() {
        list.push("intel_gpu_top".to_string());
    }
    if !intel_cards().is_empty() {
        list.push("intel_sysfs".to_string());
    }
    if list.is_empty() && which("nvtop") {
        list.push("nvtop".to_string());
    }
    list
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
    use super::{clean_name, GpuManager, GpuSample};
    use crate::config::round_two;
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

    impl Drop for Lib {
        fn drop(&mut self) {
            unsafe {
                (self.shutdown)();
                #[cfg(not(windows))]
                libc::dlclose(self.handle);
                #[cfg(windows)]
                {
                    use windows_sys::Win32::Foundation::FreeLibrary;
                    FreeLibrary(self.handle as _);
                }
            }
        }
    }

    fn sym<T>(handle: *mut c_void, name: &str) -> Result<T, String> {
        let c_name = CString::new(name).unwrap();
        #[cfg(windows)]
        let ptr = unsafe {
            use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
            GetProcAddress(handle as _, c_name.as_ptr() as *const u8)
                .map(|f| f as *mut c_void)
                .unwrap_or(std::ptr::null_mut())
        };
        #[cfg(not(windows))]
        let ptr = unsafe { libc::dlsym(handle, c_name.as_ptr()) };
        if ptr.is_null() {
            return Err(format!("missing NVML symbol {name}"));
        }
        Ok(unsafe { std::mem::transmute_copy(&ptr) })
    }

    fn load() -> Result<Lib, String> {
        #[cfg(windows)]
        let handle = unsafe {
            use windows_sys::Win32::System::LibraryLoader::LoadLibraryA;
            LoadLibraryA(b"nvml.dll\0".as_ptr()) as *mut c_void
        };
        #[cfg(not(windows))]
        let handle = unsafe {
            let name = CString::new(if cfg!(target_os = "macos") {
                "libnvidia-ml.dylib"
            } else {
                "libnvidia-ml.so.1"
            })
            .unwrap();
            libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL)
        };
        if handle.is_null() {
            return Err("failed to load NVML library".to_string());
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

    // NVML device handles are used only from the collector thread.
    unsafe impl Send for Collector {}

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
                    manager.zero_instant(&i.to_string(), &self.names[i]);
                    continue;
                }
                let mut utilization = Utilization::default();
                if unsafe { (self.lib.device_get_utilization_rates)(device, &mut utilization) }
                    != SUCCESS
                {
                    log::debug!("NVML: utilization failed (GPU likely suspended)");
                    manager.zero_instant(&i.to_string(), &self.names[i]);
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
                        mem_used = round_two(used as f64 / 1_048_576.0);
                        mem_total = round_two(total as f64 / 1_048_576.0);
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
                    ..Default::default()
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

    /// Initialize NVML synchronously; on failure return false so the
    /// caller falls through to nvidia-smi, like Go.
    pub fn try_start(manager: GpuManager) -> bool {
        match Collector::new() {
            Ok(mut collector) => {
                log::info!("NVML: monitoring {} GPU(s)", collector.devices.len());
                std::thread::spawn(move || loop {
                    collector.collect(&manager);
                    std::thread::sleep(Duration::from_secs(3));
                });
                true
            }
            Err(e) => {
                log::warn!("Failed to initialize NVML: {e}");
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AMD (rocm-smi + sysfs), Intel (intel_gpu_top + sysfs), nvtop, tegrastats
// ---------------------------------------------------------------------------

fn read_sysfs_f64(path: &std::path::Path) -> Option<f64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn read_sysfs_string(path: &std::path::Path) -> Option<String> {
    let value = std::fs::read_to_string(path).ok()?;
    let value = value.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn drm_cards(vendor: &str) -> Vec<std::path::PathBuf> {
    let root =
        std::env::var("BESZEL_DRM_SYSFS_ROOT").unwrap_or_else(|_| "/sys/class/drm".to_string());
    let mut cards = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&root) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if !name.starts_with("card") || name.contains('-') {
                continue;
            }
            if read_sysfs_string(&path.join("device/vendor"))
                .map(|v| v.eq_ignore_ascii_case(vendor))
                .unwrap_or(false)
            {
                cards.push(path);
            }
        }
    }
    cards
}

fn amd_cards() -> Vec<std::path::PathBuf> {
    drm_cards("0x1002")
}

fn intel_cards() -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
    // (card path, hwmon dir with energy1_input)
    let mut out = Vec::new();
    for card in drm_cards("0x8086") {
        let hwmon_root = card.join("device/hwmon");
        let mut fallback = None;
        if let Ok(entries) = std::fs::read_dir(&hwmon_root) {
            let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            for dir in dirs {
                if !dir.join("energy1_input").exists() {
                    continue;
                }
                if read_sysfs_string(&dir.join("name"))
                    .map(|n| n.eq_ignore_ascii_case("xe"))
                    .unwrap_or(false)
                {
                    fallback = Some(dir);
                    break;
                }
                if fallback.is_none() {
                    fallback = Some(dir);
                }
            }
        }
        if let Some(hwmon) = fallback {
            out.push((card, hwmon));
        }
    }
    out
}

fn xe_device_path() -> Option<std::path::PathBuf> {
    let root =
        std::env::var("BESZEL_DRM_SYSFS_ROOT").unwrap_or_else(|_| "/sys/class/drm".to_string());
    let entries = std::fs::read_dir(&root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        if let Ok(uevent) = std::fs::read_to_string(entry.path().join("device/uevent")) {
            if uevent.contains("DRIVER=xe") {
                return Some(entry.path().join("device"));
            }
        }
    }
    None
}

fn amd_gpu_name(device: &std::path::Path) -> String {
    if let Some(product) = read_sysfs_string(&device.join("product_name")) {
        return product;
    }
    if let Some(id) = read_sysfs_string(&device.join("device")) {
        let id = id.trim_start_matches("0x").to_ascii_lowercase();
        let revision = read_sysfs_string(&device.join("revision"))
            .map(|r| r.trim_start_matches("0x").to_ascii_lowercase())
            .unwrap_or_default();
        if let Some(name) = lookup_amdgpu_name(&id, &revision) {
            return name;
        }
        return format!("AMD GPU ({id})");
    }
    "AMD GPU".to_string()
}

/// Look up an AMD GPU name in /usr/share/libdrm/amdgpu.ids.
fn lookup_amdgpu_name(device_id: &str, revision: &str) -> Option<String> {
    let contents = std::fs::read_to_string("/usr/share/libdrm/amdgpu.ids").ok()?;
    let mut fallback = None;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Format: <device_id>, <revision_id>, <name>
        let mut parts = line.splitn(3, ',');
        let (Some(id), Some(rev), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if id.trim().eq_ignore_ascii_case(device_id) {
            let name = name.trim().to_string();
            if rev.trim().eq_ignore_ascii_case(revision) {
                return Some(normalize_amd_name(&name));
            }
            if fallback.is_none() {
                fallback = Some(normalize_amd_name(&name));
            }
        }
    }
    fallback
}

fn normalize_amd_name(name: &str) -> String {
    // Go trims standard suffixes and keeps the "AMD " prefix.
    let mut name = name.trim();
    for suffix in [" Graphics", " Series"] {
        name = name.strip_suffix(suffix).unwrap_or(name);
    }
    name.to_string()
}

fn run_amd_sysfs(manager: GpuManager) {
    let cards = amd_cards();
    let mut failures = 0u32;
    loop {
        let mut has_data = false;
        for card in &cards {
            let device = card.join("device");
            let id = card
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let usage = read_sysfs_f64(&device.join("gpu_busy_percent"));
            let mut mem_used = read_sysfs_f64(&device.join("mem_info_vram_used"));
            let mut mem_total = read_sysfs_f64(&device.join("mem_info_vram_total"));
            // APUs (unified memory) mostly use GTT; discrete cards must
            // not have GTT inflate the numbers.
            if amd_is_unified(&device, mem_total.unwrap_or(0.0)) {
                if let (Some(gtt_used), Some(gtt_total)) = (
                    read_sysfs_f64(&device.join("mem_info_gtt_used")),
                    read_sysfs_f64(&device.join("mem_info_gtt_total")),
                ) {
                    if gtt_used > 0.0 {
                        mem_used = Some(mem_used.unwrap_or(0.0) + gtt_used);
                        mem_total = Some(mem_total.unwrap_or(0.0) + gtt_total);
                    }
                }
            }
            let (mut temp, mut power) = (0.0, 0.0);
            if let Ok(entries) = std::fs::read_dir(device.join("hwmon")) {
                for entry in entries.flatten() {
                    let dir = entry.path();
                    if let Some(t) = read_sysfs_f64(&dir.join("temp1_input")) {
                        temp = t / 1000.0;
                    }
                    if let Some(p) = read_sysfs_f64(&dir.join("power1_average"))
                        .or_else(|| read_sysfs_f64(&dir.join("power1_input")))
                    {
                        power += p / 1_000_000.0;
                    }
                }
            }
            if usage.is_none() && mem_used.is_none() && temp == 0.0 {
                continue;
            }
            has_data = true;
            manager.record(GpuSample {
                id,
                name: amd_gpu_name(&device),
                temperature: temp,
                memory_used: bytes_to_megabytes(mem_used.unwrap_or(0.0)),
                memory_total: bytes_to_megabytes(mem_total.unwrap_or(0.0)),
                usage: usage.unwrap_or(0.0),
                power,
                ..Default::default()
            });
        }
        if has_data {
            failures = 0;
            std::thread::sleep(Duration::from_secs(3));
        } else {
            failures += 1;
            if failures <= 5 {
                log::warn!("No AMD GPU data from sysfs (failures: {failures})");
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}

fn amd_is_unified(device: &std::path::Path, vram_total: f64) -> bool {
    // gpu_metrics header: u16 size, u8 format_revision (1=discrete,
    // 2/3=APU). Without a table, fall back to dedicated VRAM size.
    if let Ok(header) = std::fs::read(device.join("gpu_metrics")) {
        if header.len() >= 4 {
            match header[2] {
                1 => return false,
                2 | 3 => return true,
                _ => {}
            }
        }
    }
    vram_total > 0.0 && vram_total < (2u64 << 30) as f64
}

/// Parse rocm-smi --json output.
pub fn parse_rocm_smi(output: &str) -> Vec<GpuSample> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(output) else {
        return Vec::new();
    };
    let Some(cards) = value.as_object() else {
        return Vec::new();
    };
    let get = |card: &serde_json::Value, key: &str| -> f64 {
        card.get(key)
            .and_then(|v| v.as_str())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0.0)
    };
    let mut samples = Vec::new();
    for card in cards.values() {
        let id = card
            .get("GUID")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        let mut power = get(card, "Average Graphics Package Power (W)");
        if power == 0.0 {
            power = get(card, "Current Socket Graphics Package Power (W)");
        }
        samples.push(GpuSample {
            id,
            name: card
                .get("Card series")
                .and_then(|v| v.as_str())
                .unwrap_or("AMD GPU")
                .to_string(),
            temperature: get(card, "Temperature (Sensor edge) (C)"),
            memory_used: bytes_to_megabytes(get(card, "VRAM Total Used Memory (B)")),
            memory_total: bytes_to_megabytes(get(card, "VRAM Total Memory (B)")),
            usage: get(card, "GPU use (%)"),
            power,
            ..Default::default()
        });
    }
    samples
}

fn run_rocm_smi(manager: GpuManager) {
    let mut failures = 0u32;
    loop {
        let output = std::process::Command::new("rocm-smi")
            .args([
                "--showid",
                "--showtemp",
                "--showuse",
                "--showpower",
                "--showproductname",
                "--showmeminfo",
                "vram",
                "--json",
            ])
            .stdin(std::process::Stdio::null())
            .output();
        let samples = match &output {
            Ok(out) => parse_rocm_smi(&String::from_utf8_lossy(&out.stdout)),
            Err(_) => Vec::new(),
        };
        if samples.is_empty() {
            failures += 1;
            if failures > 5 {
                log::warn!("rocm-smi produced no valid data, stopping collector");
                return;
            }
            log::warn!("Error collecting AMD GPU data via rocm-smi");
        } else {
            failures = 0;
            for sample in samples {
                manager.record(sample);
            }
        }
        std::thread::sleep(Duration::from_millis(4300));
    }
}

fn run_intel_sysfs(manager: GpuManager) {
    let cards = intel_cards();
    // card id -> (microjoules, instant) for energy1 and package counters
    let mut energy_prev: HashMap<String, (u64, std::time::Instant)> = HashMap::new();
    let mut failures = 0u32;
    loop {
        let mut has_data = false;
        for (card, hwmon) in &cards {
            let device = card.join("device");
            let id = card
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let Some(energy) = read_sysfs_f64(&hwmon.join("energy1_input")) else {
                continue;
            };
            let now = std::time::Instant::now();
            let mut power_from = |key: String, microjoules: u64| -> f64 {
                let prev = energy_prev.insert(key, (microjoules, now));
                match prev {
                    Some((prev_uj, prev_at)) if microjoules >= prev_uj => {
                        let elapsed = now.duration_since(prev_at).as_secs_f64();
                        if elapsed > 0.0 {
                            (microjoules - prev_uj) as f64 / 1_000_000.0 / elapsed
                        } else {
                            0.0
                        }
                    }
                    _ => 0.0,
                }
            };
            let power = power_from(id.clone(), energy as u64);
            let mut power_pkg = 0.0;
            if let Ok(entries) = std::fs::read_dir(hwmon) {
                let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                paths.sort();
                for path in paths {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    if name.starts_with("energy")
                        && name.ends_with("_input")
                        && name != "energy1_input"
                    {
                        if let Some(pkg_energy) = read_sysfs_f64(&path) {
                            power_pkg = power_from(format!("{id}:{name}"), pkg_energy as u64);
                        }
                        break;
                    }
                }
            }
            let mut temp = 0.0;
            if let Ok(entries) = std::fs::read_dir(hwmon) {
                let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                paths.sort();
                for path in paths {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    if name.starts_with("temp") && name.ends_with("_input") {
                        if let Some(t) = read_sysfs_f64(&path) {
                            if t > 0.0 {
                                temp = t / 1000.0;
                                break;
                            }
                        }
                    }
                }
            }
            let mem_used = [
                "mem_info_vram_used",
                "mem_info_lmem_used",
                "mem_info_local_mem_used",
            ]
            .iter()
            .find_map(|f| read_sysfs_f64(&device.join(f)));
            let mem_total = [
                "mem_info_vram_total",
                "mem_info_lmem_total",
                "mem_info_local_mem_total",
            ]
            .iter()
            .find_map(|f| read_sysfs_f64(&device.join(f)));
            let name = read_sysfs_string(&device.join("product_name"))
                .or_else(|| read_sysfs_string(&device.join("name")))
                .unwrap_or_else(|| format!("Intel GPU {id}"));
            has_data = true;
            manager.record(GpuSample {
                id,
                name,
                temperature: temp,
                memory_used: bytes_to_megabytes(mem_used.unwrap_or(0.0)),
                memory_total: bytes_to_megabytes(mem_total.unwrap_or(0.0)),
                usage: read_sysfs_f64(&device.join("gpu_busy_percent")).unwrap_or(0.0),
                power,
                power_pkg,
                ..Default::default()
            });
        }
        if has_data {
            failures = 0;
            std::thread::sleep(Duration::from_secs(3));
        } else {
            failures += 1;
            if failures > 5 {
                log::warn!("No Intel GPU data from sysfs, stopping collector");
                return;
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}

/// Parse one intel_gpu_top -J sample object.
pub fn parse_intel_gpu_top_sample(value: &serde_json::Value) -> Option<GpuSample> {
    let power_gpu = value
        .pointer("/power/GPU")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let power_pkg = value
        .pointer("/power/Package")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    if !(0.0..=5000.0).contains(&power_gpu) || !(0.0..=5000.0).contains(&power_pkg) {
        return None;
    }
    let mut engines = std::collections::BTreeMap::new();
    if let Some(map) = value.get("engines").and_then(|v| v.as_object()) {
        for (key, engine) in map {
            if let Some(busy) = engine.get("busy").and_then(|v| v.as_f64()) {
                *engines.entry(intel_engine_class(key)).or_insert(0.0) += busy;
            }
        }
    }
    Some(GpuSample {
        id: "i0".to_string(),
        name: "GPU".to_string(),
        power: power_gpu,
        power_pkg,
        engines,
        ..Default::default()
    })
}

fn intel_engine_class(key: &str) -> String {
    // Keys are class names ("Render/3D", "Video") in class view, which
    // JSON output uses by default since v1.28, and instance names
    // ("Render/3D/0", "Video/1") in physical view, which older versions
    // use. Strip only a trailing numeric instance, like Go.
    if let Some((class, instance)) = key.rsplit_once('/') {
        if !instance.is_empty() && instance.bytes().all(|b| b.is_ascii_digit()) {
            return class.to_string();
        }
    }
    key.to_string()
}

fn run_intel_gpu_top(manager: GpuManager) {
    let mut failures = 0u32;
    loop {
        let mut args = vec!["-s".to_string(), "3300".to_string(), "-J".to_string()];
        if let Some(device) = get_env("INTEL_GPU_DEVICE") {
            if !device.is_empty() {
                args.push("-d".to_string());
                args.push(device);
            }
        }
        let mut valid = false;
        match std::process::Command::new("intel_gpu_top")
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    // Samples are successive JSON objects, optionally
                    // wrapped in an array; read the stream and extract
                    // top-level objects by brace matching.
                    let mut reader = BufReader::new(stdout);
                    let mut buffer = String::new();
                    let mut skipped_first = false;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => buffer.push_str(&line),
                        }
                        while let Some((object, rest)) = extract_json_object(&buffer) {
                            buffer = rest;
                            let Ok(value) = serde_json::from_str::<serde_json::Value>(&object)
                            else {
                                continue;
                            };
                            if !skipped_first {
                                skipped_first = true;
                                continue;
                            }
                            if let Some(sample) = parse_intel_gpu_top_sample(&value) {
                                valid = true;
                                manager.record(sample);
                            }
                        }
                    }
                }
                let _ = child.wait();
            }
            Err(e) => log::warn!("intel_gpu_top failed to start: {e}"),
        }
        if valid {
            failures = 0;
        } else {
            failures += 1;
            if failures > 5 {
                log::warn!("intel_gpu_top produced no valid data, stopping collector");
                return;
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Extract the first complete top-level JSON object from a stream
/// buffer, skipping array brackets/commas/whitespace. Returns the
/// object text and the remaining buffer, or None if incomplete.
fn extract_json_object(buffer: &str) -> Option<(String, String)> {
    let start = buffer.find('{')?;
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in buffer[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let end = start + i + 1;
                    return Some((buffer[start..end].to_string(), buffer[end..].to_string()));
                }
            }
            _ => {}
        }
    }
    None
}

/// Parse one nvtop -lP JSON snapshot array.
pub fn parse_nvtop(output: &str) -> Vec<GpuSample> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(output) else {
        return Vec::new();
    };
    let Some(snapshots) = value.as_array() else {
        return Vec::new();
    };
    let num = |sample: &serde_json::Value, key: &str| -> Option<f64> {
        sample
            .get(key)?
            .as_str()?
            .trim()
            .trim_end_matches(['C', 'W', '%'])
            .parse()
            .ok()
    };
    let mut samples = Vec::new();
    for (i, sample) in snapshots.iter().enumerate() {
        let mut name = sample
            .get("device_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            name = xe_gpu_name();
        }
        let mut engines = std::collections::BTreeMap::new();
        for (key, engine) in [
            ("encode_decode", "ENC/DEC"),
            ("encode", "ENC"),
            ("decode", "DEC"),
        ] {
            if let Some(value) = num(sample, key) {
                engines.insert(engine.to_string(), value);
            }
        }
        samples.push(GpuSample {
            id: format!("n{i}"),
            name,
            temperature: num(sample, "temp").unwrap_or(0.0),
            memory_used: bytes_to_megabytes(num(sample, "mem_used").unwrap_or(0.0)),
            memory_total: bytes_to_megabytes(num(sample, "mem_total").unwrap_or(0.0)),
            usage: num(sample, "gpu_util").unwrap_or(0.0),
            power: num(sample, "power_draw").unwrap_or(0.0),
            engines,
            ..Default::default()
        });
    }
    samples
}

fn xe_gpu_name() -> String {
    if let Some(device) = xe_device_path() {
        if let Some(id) = read_sysfs_string(&device.join("device")) {
            return format!(
                "Intel GPU ({})",
                id.trim_start_matches("0x").to_ascii_lowercase()
            );
        }
    }
    "GPU".to_string()
}

fn run_nvtop(manager: GpuManager, mut on_failure: Option<Box<dyn FnOnce() + Send>>) {
    let mut failures = 0u32;
    loop {
        let mut valid = false;
        match std::process::Command::new("nvtop")
            .args(["-lP", "-d", "30"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    let mut reader = BufReader::new(stdout);
                    let mut buffer = String::new();
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => buffer.push_str(&line),
                        }
                        // Snapshots are successive JSON arrays.
                        while let Some((array, rest)) = extract_json_array(&buffer) {
                            buffer = rest;
                            for sample in parse_nvtop(&array) {
                                valid = true;
                                manager.record(sample);
                            }
                        }
                    }
                }
                let _ = child.wait();
            }
            Err(e) => log::warn!("nvtop failed to start: {e}"),
        }
        if valid {
            failures = 0;
        } else if let Some(fallback) = on_failure.take() {
            log::warn!("nvtop produced no valid data, falling back to remaining collectors");
            fallback();
            return;
        } else {
            failures += 1;
            if failures > 5 {
                log::warn!("nvtop produced no valid data, stopping collector");
                return;
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn extract_json_array(buffer: &str) -> Option<(String, String)> {
    let start = buffer.find('[')?;
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in buffer[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '[' | '{' => depth += 1,
            ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    let end = start + i + 1;
                    return Some((buffer[start..end].to_string(), buffer[end..].to_string()));
                }
            }
            _ => {}
        }
    }
    None
}

/// Parse one tegrastats line (Jetson).
pub fn parse_tegrastats(line: &str) -> Option<GpuSample> {
    let find_number_after = |marker: &str| -> Option<f64> {
        let start = line.find(marker)? + marker.len();
        let rest = line[start..].trim_start();
        let digits: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        digits.parse().ok()
    };
    let mut sample = GpuSample {
        id: "0".to_string(),
        name: "GPU".to_string(),
        ..Default::default()
    };
    let mut any = false;
    if let Some(ram) = line.find("RAM ") {
        let rest = &line[ram + 4..];
        if let Some((used, total)) = rest.split_once('/') {
            if let (Ok(used), Ok(total)) = (
                used.trim().parse::<f64>(),
                total
                    .trim()
                    .trim_end_matches("MB")
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches("MB")
                    .parse::<f64>(),
            ) {
                sample.memory_used = used;
                sample.memory_total = total;
                any = true;
            }
        }
    }
    if let Some(usage) = find_number_after("GR3D_FREQ ") {
        sample.usage = usage;
        any = true;
    }
    for marker in ["tj@", "GPU@"] {
        if let Some(temp) = find_number_after(marker) {
            sample.temperature = temp;
            any = true;
            break;
        }
    }
    for marker in ["GPU_SOC ", "CPU_GPU_CV ", "VDD_SYS_GPU "] {
        if let Some(power_mw) = find_number_after(marker) {
            sample.power = power_mw / 1000.0;
            any = true;
            break;
        }
    }
    if any {
        Some(sample)
    } else {
        None
    }
}

fn run_tegrastats(manager: GpuManager) {
    let mut failures = 0u32;
    loop {
        let mut valid = false;
        match std::process::Command::new("tegrastats")
            .args(["--interval", "3700"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    for line in BufReader::new(stdout).lines() {
                        let Ok(line) = line else { break };
                        if let Some(sample) = parse_tegrastats(&line) {
                            valid = true;
                            manager.record(sample);
                        }
                    }
                }
                let _ = child.wait();
            }
            Err(e) => log::warn!("tegrastats failed to start: {e}"),
        }
        if valid {
            failures = 0;
        } else {
            failures += 1;
        }
        let wait = Duration::from_secs((5u64 << failures.saturating_sub(1).min(6)).min(300));
        std::thread::sleep(wait);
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
        assert_eq!(sample.memory_used, 1024.0);
        assert_eq!(sample.memory_total, 16384.0);
        assert_eq!(sample.usage, 37.0);
        assert_eq!(sample.power, 85.5);
    }

    #[test]
    fn rejects_garbage_lines() {
        assert!(parse_nvidia_smi_line("").is_none());
        assert!(parse_nvidia_smi_line("No devices were found").is_none());
    }

    #[test]
    fn parses_rocm_smi_json() {
        let samples = parse_rocm_smi(
            r#"{"card0":{"GUID":"1234","Card series":"Radeon RX 7900","Temperature (Sensor edge) (C)":"55","VRAM Total Used Memory (B)":"2000000000","VRAM Total Memory (B)":"20000000000","GPU use (%)":"42","Average Graphics Package Power (W)":"180"}}"#,
        );
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].name, "Radeon RX 7900");
        assert_eq!(samples[0].usage, 42.0);
        assert_eq!(samples[0].memory_used, 1907.35);
        assert_eq!(samples[0].power, 180.0);
    }

    #[test]
    fn parses_nvtop_snapshot() {
        let samples = parse_nvtop(
            r#"[{"device_name":"Intel Arc","temp":"50C","power_draw":"75W","gpu_util":"60%","encode":"10%","decode":"5%","mem_total":"8000000000","mem_used":"1000000000"}]"#,
        );
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].temperature, 50.0);
        assert_eq!(samples[0].engines["ENC"], 10.0);
    }

    #[test]
    fn parses_intel_gpu_top_sample() {
        let value: serde_json::Value = serde_json::json!({
            "power": {"GPU": 12.5, "Package": 30.0},
            "engines": {"Render/3D/0": {"busy": 40.0}, "Video/0": {"busy": 5.0}}
        });
        let sample = parse_intel_gpu_top_sample(&value).unwrap();
        assert_eq!(sample.power, 12.5);
        assert_eq!(sample.power_pkg, 30.0);
        assert_eq!(sample.engines["Render/3D"], 40.0);
    }

    #[test]
    fn parses_tegrastats_line() {
        let sample =
            parse_tegrastats("RAM 2048/8192MB GR3D_FREQ 37% tj@51.5C GPU_SOC 4500mW").unwrap();
        assert_eq!(sample.memory_used, 2048.0);
        assert_eq!(sample.usage, 37.0);
        assert_eq!(sample.temperature, 51.5);
        assert_eq!(sample.power, 4.5);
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
                ..Default::default()
            });
        }
        let data = manager.current(60_000);
        assert_eq!(data["0"].usage, 30.0);
        assert_eq!(data["0"].power, 15.0);
        // No new samples: last average is returned again.
        let data = manager.current(60_000);
        assert_eq!(data["0"].usage, 30.0);
    }

    #[test]
    fn temperature_rounded_and_suspended_zeroed() {
        let manager = GpuManager {
            state: Arc::new(Mutex::new(State::default())),
        };
        manager.record(GpuSample {
            id: "0".into(),
            name: "RTX".into(),
            temperature: 51.234,
            memory_used: 100.0,
            memory_total: 1000.0,
            usage: 10.0,
            ..Default::default()
        });
        assert_eq!(manager.current(60_000)["0"].temperature, 51.23);
        manager.zero_instant("0", "RTX");
        let data = manager.current(60_000);
        assert_eq!(data["0"].temperature, 0.0);
        assert_eq!(data["0"].memory_used, 0.0);
        assert_eq!(data["0"].memory_total, 1000.0);
    }
}
