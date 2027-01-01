//! Runtime agent state, data collection orchestration and request handlers.

use crate::config::{bytes_to_gigabytes, get_env, round_two};
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use crate::config::proc_root;
use crate::fingerprint::get_fingerprint;
use crate::monitoring::cpu::CpuCollector;
use crate::monitoring::disk::DiskCollector;
use crate::monitoring::docker::DockerManager;
use crate::monitoring::gpu::GpuManager;
use crate::monitoring::memory::MemoryCollector;
use crate::monitoring::monitors::{sync_response_value, MonitorManager};
use crate::monitoring::network::NetworkCollector;
use crate::monitoring::packages::PackageUpdatesManager;
use crate::monitoring::proxmox::{proxmox_guest_counts, proxmox_user_error, ProxmoxManager};
use crate::monitoring::sensors::SensorCollector;
use crate::monitoring::smart::SmartManager;
use crate::monitoring::storage::{btrfs_mount_id, StoragePoolManager};
use crate::monitoring::systemd::SystemdManager;
use crate::monitoring::{system, NameFilter};
use crate::wire::{
    CombinedData, DataRequestOptions, Details, FsStats, Info, MonitorResult, MonitorSyncRequest,
    PackageUpdates, ResponsePayload, Stats, ACTION_CHECK_FINGERPRINT, ACTION_GET_CONTAINER_INFO,
    ACTION_GET_CONTAINER_LOGS, ACTION_GET_DATA, ACTION_GET_PACKAGE_UPDATES,
    ACTION_GET_PROXMOX_GUEST_DETAILS, ACTION_GET_SMART_DATA, ACTION_GET_SYSTEMD_INFO,
    ACTION_GET_SYSTEMD_LOGS, ACTION_GET_ZFS_DATA, ACTION_SYNC_NETWORK_MONITORS, CACHE_TIME_DEFAULT,
    CONNECTION_TYPE_SSH,
};
use crate::VERSION;
use ciborium::Value;
use ssh_key::PublicKey;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use crate::AtomicI64Compat as AtomicI64;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const SYSTEMD_REFRESH_INTERVAL: Duration = Duration::from_secs(10 * 60);

struct CacheEntry {
    data: CombinedData,
    last_update: Instant,
    /// Pre-encoded CBOR of `data` per connection type, so cached
    /// GetData responses skip clone + Value build + encode.
    encoded: HashMap<u8, Vec<u8>>,
}

struct AgentInner {
    details: Details,
    info: Info,
    details_dirty: bool,
    last_systemd_refresh: Instant,
    cpu: CpuCollector,
    people: MemoryCollector,
    disk: DiskCollector,
    network: NetworkCollector,
    sensors: SensorCollector,
    docker: DockerManager,
    gpu: Option<GpuManager>,
    systemd: Option<SystemdManager>,
    smart: Option<SmartManager>,
    storage: StoragePoolManager,
    packages: Option<PackageUpdatesManager>,
    cache: HashMap<u16, CacheEntry>,
}

/// The running agent. Safe to share across WebSocket and SSH tasks.
pub struct Agent {
    pub data_dir: String,
    pub keys: Vec<PublicKey>,
    pub force_use_cgroup: bool,
    pub fingerprint: String,
    pub hostname: String,
    pub monitor_manager: Arc<MonitorManager>,
    proxmox: Option<Arc<ProxmoxManager>>,
    /// SSH listen address, used to report the port during universal-token setup.
    pub server_addr: std::sync::Mutex<String>,
    inner: Arc<Mutex<AgentInner>>,
    last_hub_request_ns: AtomicI64,
}

impl Agent {
    pub async fn new(data_dir: Option<String>, keys: Vec<PublicKey>) -> Self {
        let resolved_dir = match data_dir {
            Some(dir) => dir,
            None => crate::config::get_data_dir(&[])
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
        };

        let force_use_cgroup = get_env("USE_CGROUP").map(|v| v == "true").unwrap_or(false);
        let mem_calc = get_env("MEM_CALC").unwrap_or_default();

        let docker = DockerManager::new();
        let proxmox = ProxmoxManager::from_env();
        let mut details = system::collect_details(force_use_cgroup);
        let hostname = details.hostname.clone();

        // Docker's /info may override the OS/kernel/CPU/memory reported by
        // the host, and systemd probing shells out to systemctl/journalctl.
        // Both used to be awaited here, delaying the SSH listener by
        // hundreds of milliseconds (seconds when a probe times out). They
        // now run in background tasks spawned below and merge their
        // results into `inner` when ready, marking details dirty so the
        // hub receives the updated payload on the next default-interval
        // response.
        // Container cpuset wins over Docker NCPU, like Go.
        let cpuset_threads = crate::monitoring::cpu::container_cpu_count(force_use_cgroup)
            .filter(|count| *count > 0)
            .map(|count| count as i64);
        if let Some(count) = cpuset_threads {
            details.threads = count;
        }
        if details.threads > 0 && details.threads < details.cores {
            details.cores = details.threads;
        }

        let mut info = system::base_info(VERSION);
        info.hostname = details.hostname.clone();
        info.kernel_version = details.kernel.clone();
        info.cores = details.cores;
        info.threads = details.threads;
        info.cpu_model = details.cpu_model.clone();
        info.os = details.os;
        info.podman = details.podman;

        let smart = Some(SmartManager::default());
        let packages = PackageUpdatesManager::new(&resolved_dir);

        let mut inner = AgentInner {
            details,
            info,
            details_dirty: false,
            last_systemd_refresh: Instant::now(),
            cpu: CpuCollector::new(force_use_cgroup),
            people: MemoryCollector::new(&mem_calc, force_use_cgroup),
            disk: DiskCollector::new(),
            network: NetworkCollector::new(),
            sensors: SensorCollector::new(),
            docker,
            gpu: GpuManager::start(),
            systemd: None,
            smart,
            storage: StoragePoolManager::new(),
            packages,
            cache: HashMap::new(),
        };
        // Collect the initial memory total/snapshot so the details payload is
        // accurate before the first hub request.
        if let Some(metrics) = inner.people.collect() {
            if inner.details.memory_total != metrics.total {
                inner.details.memory_total = metrics.total;
                inner.details_dirty = true;
            }
        }

        let fingerprint = get_fingerprint(
            &resolved_dir,
            &inner.details.hostname,
            &inner.details.cpu_model,
        );

        let inner = Arc::new(Mutex::new(inner));
        if tokio::runtime::Handle::try_current().is_ok() {
            // Background systemd probe (systemctl/journalctl + initial
            // service collect); installed into `inner` when ready.
            let inner_systemd = inner.clone();
            tokio::spawn(async move {
                if let Some(manager) = SystemdManager::new().await {
                    let mut inner = inner_systemd.lock().await;
                    inner.info.systemd_logs = manager.logs_enabled;
                    inner.systemd = Some(manager);
                    inner.last_systemd_refresh = Instant::now();
                }
            });
            // Background Docker /info host refresh.
            let inner_docker = inner.clone();
            tokio::spawn(async move {
                let mut probe = DockerManager::new();
                let (podman, host_os, host_kernel, host_ncpu, host_memtotal) =
                    probe.refresh_host().await;
                if !podman
                    && host_os.is_empty()
                    && host_kernel.is_empty()
                    && host_ncpu == 0
                    && host_memtotal == 0
                {
                    return;
                }
                let mut inner = inner_docker.lock().await;
                inner.docker.mark_podman(podman);
                inner.details.podman = podman;
                if cfg!(any(target_os = "windows", target_os = "macos")) {
                    inner.info.podman = podman;
                    inner.details_dirty = true;
                    return;
                }
                if !host_os.is_empty() {
                    inner.details.os_name = host_os;
                }
                if !host_kernel.is_empty() {
                    inner.details.kernel = host_kernel.clone();
                    inner.info.kernel_version = host_kernel;
                }
                if host_ncpu > 0 && cpuset_threads.is_none() {
                    inner.details.threads = host_ncpu;
                    if inner.details.threads < inner.details.cores {
                        inner.details.cores = inner.details.threads;
                    }
                }
                if host_memtotal > 0 && inner.details.memory_total == 0 {
                    inner.details.memory_total = host_memtotal;
                }
                inner.info.podman = podman;
                inner.details_dirty = true;
            });
        }

        Self {
            data_dir: resolved_dir,
            keys,
            force_use_cgroup,
            fingerprint,
            hostname,
            monitor_manager: Arc::new(MonitorManager::new()),
            proxmox,
            server_addr: std::sync::Mutex::new(String::new()),
            inner,
            last_hub_request_ns: AtomicI64::new(0),
        }
    }

    pub fn server_addr(&self) -> String {
        self.server_addr.lock().unwrap().clone()
    }

    pub fn set_server_addr(&self, addr: String) {
        *self.server_addr.lock().unwrap() = addr;
    }

    pub fn mark_hub_request(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        self.last_hub_request_ns.store(now, Ordering::SeqCst);
        self.monitor_manager.mark_hub_request();
    }

    pub fn hub_idle_for(&self, duration: Duration) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        now.saturating_sub(self.last_hub_request_ns.load(Ordering::SeqCst))
            >= duration.as_nanos() as i64
    }

    pub async fn force_systemd_refresh(&self) {
        let mut inner = self.inner.lock().await;
        if let Some(manager) = inner.systemd.as_mut() {
            manager.collect().await;
            inner.last_systemd_refresh = Instant::now();
        }
    }

    /// Handle a decoded hub request and return the payload to encode.
    pub async fn handle_request(
        &self,
        action: u8,
        data: &Value,
        connection_type: u8,
    ) -> Result<ResponsePayload, String> {
        match action {
            ACTION_GET_DATA => {
                let options = DataRequestOptions::from_value(data);
                self.mark_hub_request();
                let bytes = self.gather_stats(options, connection_type).await;
                Ok(ResponsePayload::EncodedSystemData(bytes))
            }
            ACTION_CHECK_FINGERPRINT => Err("unsupported action".to_string()),
            ACTION_GET_CONTAINER_LOGS => {
                let Some(container_id) = crate::wire::request_container_id(data) else {
                    return Ok(ResponsePayload::Text(String::new()));
                };
                let mut inner = self.inner.lock().await;
                match inner.docker.get_logs(&container_id).await {
                    Ok(logs) => Ok(ResponsePayload::Text(logs)),
                    Err(e) => Err(e),
                }
            }
            ACTION_GET_CONTAINER_INFO => {
                let Some(container_id) = crate::wire::request_container_id(data) else {
                    return Ok(ResponsePayload::Text(String::new()));
                };
                let mut inner = self.inner.lock().await;
                match inner.docker.get_info(&container_id).await {
                    Ok(info) => Ok(ResponsePayload::Text(info)),
                    Err(e) => Err(e),
                }
            }
            ACTION_GET_SMART_DATA => {
                let mut inner = self.inner.lock().await;
                let Some(manager) = inner.smart.as_mut() else {
                    return Ok(ResponsePayload::SmartData {
                        data: BTreeMap::new(),
                        complete: false,
                    });
                };
                let (complete, result) = manager.refresh().await;
                if let Err(err) = result {
                    log::debug!("smart refresh failed: {err}");
                }
                Ok(ResponsePayload::SmartData {
                    data: manager.current_data(),
                    complete,
                })
            }
            ACTION_GET_SYSTEMD_INFO => {
                let inner = self.inner.lock().await;
                let Some(manager) = inner.systemd.as_ref() else {
                    return Err("unsupported operation".to_string());
                };
                let service_name = crate::wire::request_service_name(data).unwrap_or_default();
                if service_name.is_empty() {
                    return Err("service name is required".to_string());
                }
                let value = manager.details(&service_name).await?;
                Ok(ResponsePayload::ServiceInfo(json_to_cbor(&value)))
            }
            ACTION_GET_SYSTEMD_LOGS => {
                let inner = self.inner.lock().await;
                let Some(manager) = inner.systemd.as_ref() else {
                    return Err("unsupported operation".to_string());
                };
                let service_name = crate::wire::request_service_name(data).unwrap_or_default();
                if service_name.is_empty() {
                    return Err("service name is required".to_string());
                }
                let logs = manager.logs(&service_name).await?;
                Ok(ResponsePayload::Text(logs))
            }
            ACTION_GET_ZFS_DATA => {
                let force = crate::wire::request_zfs_force(data);
                let mut inner = self.inner.lock().await;
                let detail = inner.storage.get_detail(force).await;
                Ok(ResponsePayload::Generic(detail.to_value()))
            }
            ACTION_SYNC_NETWORK_MONITORS => {
                let request = MonitorSyncRequest::from_value(data);
                let result = self.monitor_manager.handle_sync_request(&request).await?;
                Ok(ResponsePayload::Generic(sync_response_value(result)))
            }
            ACTION_GET_PACKAGE_UPDATES => {
                let inner = self.inner.lock().await;
                let updates = match &inner.packages {
                    Some(manager) => manager.list().await,
                    None => PackageUpdates::default(),
                };
                Ok(ResponsePayload::Generic(updates.to_value()))
            }
            ACTION_GET_PROXMOX_GUEST_DETAILS => {
                let Some(manager) = &self.proxmox else {
                    return Err("unsupported operation".to_string());
                };
                let vmid = crate::wire::get_u64(data, 0).unwrap_or(0) as u32;
                if vmid == 0 {
                    return Err("vmid is required".to_string());
                }
                match manager.guest_details(vmid).await {
                    Ok(details) => Ok(ResponsePayload::Generic(details.to_value())),
                    Err(err) => Err(proxmox_user_error(&err)),
                }
            }
            other => Err(format!("unknown action: {other}")),
        }
    }

    /// Snapshot details for the fingerprint response's universal-token flow.
    pub async fn details_hostname(&self) -> String {
        let inner = self.inner.lock().await;
        inner.details.hostname.clone()
    }

    pub async fn gather_legacy_data(&self) -> CombinedData {
        let options = DataRequestOptions {
            cache_time_ms: CACHE_TIME_DEFAULT,
            include_details: false,
        };
        self.gather_stats_inner(options, CONNECTION_TYPE_SSH, true)
            .await
            .1
            .unwrap_or_default()
    }

    async fn gather_stats(&self, options: DataRequestOptions, connection_type: u8) -> Vec<u8> {
        self.gather_stats_inner(options, connection_type, false)
            .await
            .0
    }

    async fn gather_stats_inner(
        &self,
        options: DataRequestOptions,
        connection_type: u8,
        want_data: bool,
    ) -> (Vec<u8>, Option<CombinedData>) {
        let mut inner = self.inner.lock().await;
        let cache_time_ms = options.cache_time_ms;

        if let Some(entry) = inner.cache.get_mut(&cache_time_ms) {
            let fresh =
                entry.last_update.elapsed() < Duration::from_millis(cache_time_ms as u64 / 2);
            if fresh {
                log::debug!("Cached data: cacheTimeMs={cache_time_ms}");
                if let Some(bytes) = entry.encoded.get(&connection_type) {
                    let bytes = bytes.clone();
                    let data = want_data.then(|| {
                        let mut data = entry.data.clone();
                        data.info.connection_type = connection_type;
                        data
                    });
                    return (bytes, data);
                }
                let mut data = entry.data.clone();
                data.info.connection_type = connection_type;
                let bytes = crate::wire::encode_value(&data.to_value()).unwrap_or_default();
                entry.encoded.insert(connection_type, bytes.clone());
                return (bytes, want_data.then_some(data));
            }
        }

        let mut data = CombinedData {
            stats: Stats::default(),
            info: inner.info.clone(),
            ..Default::default()
        };

        // Sensors (temperature, fans, battery) and CPU/memory/disk/network are
        // synchronous reads. Storage and containers are async.
        let sensor_result = inner.sensors.collect();
        let mut dashboard_temp = sensor_result.dashboard_temp;
        data.stats.temperatures = sensor_result.temperatures;
        data.stats.fans = sensor_result.fans;
        data.stats.battery = sensor_result.battery;
        data.stats.batteries = sensor_result.batteries;

        if let Some(gpu) = &inner.gpu {
            let gpu_data = gpu.current(cache_time_ms);
            let mut highest_gpu_temp = 0.0f64;
            for gpu in gpu_data.values() {
                if gpu.temperature > 0.0 {
                    data.stats
                        .temperatures
                        .insert(gpu.name.clone(), gpu.temperature);
                    // Dashboard temp follows Go: a configured primary
                    // sensor wins, GPU temp only fills an unset dashboard.
                    if inner.sensors.primary_sensor() == gpu.name {
                        dashboard_temp = gpu.temperature;
                    }
                    highest_gpu_temp = highest_gpu_temp.max(gpu.temperature);
                }
            }
            if dashboard_temp == 0.0 {
                dashboard_temp = highest_gpu_temp;
            }
            data.stats.gpu_data = gpu_data;
        }

        let (cpu_metrics, cpu_cores_usage) = inner.cpu.collect_with_cores(cache_time_ms);
        data.stats.cpu = round_two(cpu_metrics.total);
        data.stats.cpu_breakdown = CpuCollector::cpu_breakdown(&cpu_metrics);
        if !cpu_metrics.from_cgroup {
            data.stats.cpu_cores_usage = cpu_cores_usage;
        }
        data.stats.load_avg = read_load_avg();

        data.stats.swap_io = inner.people.swap_io(cache_time_ms);
        if let Some(memory) = inner.people.collect() {
            data.stats.mem_bytes = [memory.total, memory.used, memory.cache_buff, memory.arc];
            data.stats.mem = bytes_to_gigabytes(memory.total);
            data.stats.mem_used = bytes_to_gigabytes(memory.used);
            data.stats.mem_buff_cache = bytes_to_gigabytes(memory.cache_buff);
            data.stats.mem_zfs_arc = bytes_to_gigabytes(memory.arc);
            data.stats.mem_pct = memory.mem_pct;
            data.stats.swap_bytes = [memory.swap_total, memory.swap_used];
            data.stats.swap = bytes_to_gigabytes(memory.swap_total);
            data.stats.swap_used = bytes_to_gigabytes(memory.swap_used);
            if inner.details.memory_total != memory.total {
                inner.details.memory_total = memory.total;
                inner.details_dirty = true;
            }
        }

        let zfs_usage = inner.storage.dataset_usage().await;
        let disk_result = inner.disk.collect(cache_time_ms, &zfs_usage);
        data.stats.disk_total = disk_result.root_total_gb;
        data.stats.disk_used = disk_result.root_used_gb;
        data.stats.disk_pct = round_two(disk_result.root_pct);
        data.stats.disk_io = disk_result.disk_io;
        data.stats.disk_io_total = disk_result.disk_io_total;
        data.stats.disk_io_stats = disk_result.disk_io_stats;
        data.stats.inodes_total = disk_result.root_inodes_total;
        data.stats.inodes_used = disk_result.root_inodes_used;

        inner.storage.update(&mut data.stats).await;
        let filesystems = disk_result.filesystems.clone();
        inner
            .storage
            .mark_duplicate_charts(&mut data.stats, &filesystems, btrfs_mount_id);

        let network_result = inner.network.collect(cache_time_ms);
        data.stats.bandwidth = network_result.bandwidth;
        data.stats.network_interfaces = network_result.interfaces;
        data.stats.network_interface_errors = network_result.interface_errors;
        data.stats.tcp_connections = crate::monitoring::network::tcp_connections();
        data.stats.wifi = network_result.wifi_signals;
        if cache_time_ms == CACHE_TIME_DEFAULT {
            inner.info.wifi = network_result.wifi;
            for (iface, ap) in system::collect_wifi_aps(network_result.wifi_aps.as_deref()) {
                if let Some(signal) = ap.signal {
                    data.stats
                        .wifi
                        .insert(iface.clone(), signal.round().max(-128.0) as i8);
                }
                inner.info.wifi.insert(iface, ap);
            }
        } else {
            // Real-time requests reuse the last AP snapshot for stats, like
            // Go deriving stats signals from the full Wi-Fi snapshot.
            for (iface, ap) in &inner.info.wifi {
                if ap.ap {
                    if let Some(signal) = ap.signal {
                        data.stats
                            .wifi
                            .insert(iface.clone(), signal.round().max(-128.0) as i8);
                    }
                }
            }
        }
        data.info.wifi = inner.info.wifi.clone();

        data.containers = inner.docker.collect(cache_time_ms).await;
        // Podman may only be detected on a later collect (engine not
        // ready at startup); sync details like Go setIsPodman.
        if inner.docker.is_podman && !inner.details.podman {
            inner.details.podman = true;
            inner.info.podman = true;
            inner.details_dirty = true;
        }

        data.info.proxmox = None;
        data.info.proxmox_configured = false;
        if let Some(manager) = &self.proxmox {
            data.info.proxmox_configured = true;
            match manager.get_guests(cache_time_ms).await {
                Ok(guests) => {
                    log::debug!("Proxmox guests={}", guests.len());
                    data.info.proxmox = Some(proxmox_guest_counts(&guests));
                    data.proxmox = guests;
                }
                Err(err) => log::debug!("Proxmox err={err}"),
            }
        }

        let monitor_results: HashMap<String, MonitorResult> =
            self.monitor_manager.get_results(cache_time_ms).await;
        data.monitors = monitor_results.into_iter().collect();

        if cache_time_ms == CACHE_TIME_DEFAULT {
            let should_collect = inner
                .systemd
                .as_ref()
                .map(|m| {
                    !m.fresh() && inner.last_systemd_refresh.elapsed() >= SYSTEMD_REFRESH_INTERVAL
                })
                .unwrap_or(false);
            if should_collect {
                if let Some(manager) = inner.systemd.as_mut() {
                    manager.collect().await;
                }
                inner.last_systemd_refresh = Instant::now();
            }
            if let Some(manager) = inner.systemd.as_mut() {
                let total = manager.count();
                let failed = manager.failed_count();
                if manager.fresh() {
                    let services = manager.services_snapshot();
                    let empty = services.is_empty();
                    data.systemd_services = services;
                    data.systemd_services_updated = true;
                    if empty {
                        data.info.services = vec![0, 0];
                    } else {
                        data.info.services = vec![total, failed];
                    }
                } else if total > 0 {
                    data.info.services = vec![total, failed];
                }
            }
        }

        if let Some(packages) = inner.packages.as_ref() {
            data.info.package_updates = packages.get_counts().await;
        }

        // Build Info from the freshly collected stats.
        system::update_info_from_stats(
            &mut data.info,
            &data.stats,
            &inner.details,
            dashboard_temp,
        );
        data.info.threads = inner.details.threads;
        data.info.wifi = inner.info.wifi.clone();
        data.info.systemd_logs = inner
            .systemd
            .as_ref()
            .map(|m| m.logs_enabled)
            .unwrap_or(false);
        data.info.root_disk_name = if disk_result.root_name.is_empty() {
            String::new()
        } else {
            disk_result.root_name.clone()
        };

        data.stats.extra_fs = disk_result.extra;
        data.info.extra_fs_pct = BTreeMap::new();
        for (key, stats) in &data.stats.extra_fs {
            if stats.disk_total > 0.0 {
                data.info.extra_fs_pct.insert(
                    key.clone(),
                    round_two(stats.disk_used / stats.disk_total * 100.0),
                );
            }
        }

        data.info.connection_type = connection_type;

        // Refresh dynamic info fields that are retained across responses.
        inner.info = data.info.clone();

        let should_attach =
            cache_time_ms == CACHE_TIME_DEFAULT && (options.include_details || inner.details_dirty);
        let cached_bytes = crate::wire::encode_value(&data.to_value()).unwrap_or_default();
        if should_attach {
            inner.cache.insert(
                cache_time_ms,
                CacheEntry {
                    data: data.clone(),
                    last_update: Instant::now(),
                    encoded: HashMap::from([(connection_type, cached_bytes)]),
                },
            );
            data.details = Some(inner.details.clone());
            inner.details_dirty = false;
            let bytes = crate::wire::encode_value(&data.to_value()).unwrap_or_default();
            return (bytes, want_data.then_some(data));
        }
        let ret_data = want_data.then(|| data.clone());
        inner.cache.insert(
            cache_time_ms,
            CacheEntry {
                data,
                last_update: Instant::now(),
                encoded: HashMap::from([(connection_type, cached_bytes.clone())]),
            },
        );
        (cached_bytes, ret_data)
    }

    pub fn stop(&self) {
        self.monitor_manager.stop();
        if let Err(err) = crate::health::cleanup() {
            log::warn!("Failed to remove health file err={err}");
        }
    }
}

fn read_load_avg() -> [f64; 3] {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        return crate::monitoring::platform::load_average();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
    let mut out = [0.0; 3];
    if let Ok(content) = std::fs::read_to_string(proc_root().join("loadavg")) {
        for (i, part) in content.split_whitespace().take(3).enumerate() {
            if let Ok(v) = part.parse::<f64>() {
                out[i] = round_two(v);
            }
        }
    }
    out
    }
}

fn json_to_cbor(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Integer(i.into())
            } else if let Some(u) = n.as_u64() {
                Value::Integer(u.into())
            } else {
                Value::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::Text(s.clone()),
        serde_json::Value::Array(items) => Value::Array(items.iter().map(json_to_cbor).collect()),
        serde_json::Value::Object(map) => Value::Map(
            map.iter()
                .map(|(k, v)| (Value::Text(k.clone()), json_to_cbor(v)))
                .collect(),
        ),
    }
}

// Keep imports used only in some cfg configurations.
#[allow(dead_code)]
fn _keep_types(_: Option<&NameFilter>, _: Option<&FsStats>, _: Option<&PathBuf>) {}
