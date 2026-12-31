//! Wire types and CBOR (key-as-int) encoding for the Beszel hub protocol.

use ciborium::Value;
use std::collections::BTreeMap;

pub const CACHE_TIME_DEFAULT: u16 = 60_000;

// WebSocket action values (internal/common/common-ws.go)
pub const ACTION_GET_DATA: u8 = 0;
pub const ACTION_CHECK_FINGERPRINT: u8 = 1;
pub const ACTION_GET_CONTAINER_LOGS: u8 = 2;
pub const ACTION_GET_CONTAINER_INFO: u8 = 3;
pub const ACTION_GET_SMART_DATA: u8 = 4;
pub const ACTION_GET_SYSTEMD_INFO: u8 = 5;
pub const ACTION_GET_ZFS_DATA: u8 = 6;
pub const ACTION_SYNC_NETWORK_MONITORS: u8 = 7;
pub const ACTION_GET_PACKAGE_UPDATES: u8 = 8;
pub const ACTION_GET_SYSTEMD_LOGS: u8 = 9;
pub const ACTION_GET_PROXMOX_GUEST_DETAILS: u8 = 10;

pub const CONNECTION_TYPE_NONE: u8 = 0;
pub const CONNECTION_TYPE_SSH: u8 = 1;
pub const CONNECTION_TYPE_WEBSOCKET: u8 = 2;

fn map(pairs: Vec<(i64, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    )
}

fn int(v: i128) -> Value {
    if let Ok(i) = i64::try_from(v) {
        Value::Integer(i.into())
    } else {
        Value::Integer(
            i128::clamp(v, i64::MIN as i128, i64::MAX as i128)
                .try_into()
                .unwrap(),
        )
    }
}

fn uint(v: u64) -> Value {
    Value::Integer(v.into())
}

fn float(v: f64) -> Value {
    Value::Float(v)
}

fn text(v: &str) -> Value {
    Value::Text(v.to_string())
}

fn bytes(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

fn boolv(v: bool) -> Value {
    Value::Bool(v)
}

fn arr(values: Vec<Value>) -> Value {
    Value::Array(values)
}

fn push_float(pairs: &mut Vec<(i64, Value)>, key: i64, value: f64) {
    if value != 0.0 {
        pairs.push((key, float(value)));
    }
}

fn push_uint(pairs: &mut Vec<(i64, Value)>, key: i64, value: u64) {
    if value != 0 {
        pairs.push((key, uint(value)));
    }
}

fn push_text(pairs: &mut Vec<(i64, Value)>, key: i64, value: &str) {
    if !value.is_empty() {
        pairs.push((key, text(value)));
    }
}

/// Decode a CBOR slice into `ciborium::Value`.
pub fn decode_value(data: &[u8]) -> Result<Value, String> {
    ciborium::from_reader(data).map_err(|e| format!("cbor decode: {e}"))
}

/// Encode a `Value` to CBOR bytes.
pub fn encode_value(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| format!("cbor encode: {e}"))?;
    Ok(out)
}

pub fn value_as_map(value: &Value) -> Option<&[(Value, Value)]> {
    match value {
        Value::Map(m) => Some(m),
        _ => None,
    }
}

pub fn map_get<'a>(value: &'a Value, key: i64) -> Option<&'a Value> {
    let entries = value_as_map(value)?;
    for (k, v) in entries {
        if let Value::Integer(i) = k {
            if i128::from(*i) == key as i128 {
                return Some(v);
            }
        }
        if let Value::Text(s) = k {
            if s == &key.to_string() {
                return Some(v);
            }
        }
    }
    None
}

pub fn get_u64(value: &Value, key: i64) -> Option<u64> {
    match map_get(value, key)? {
        Value::Integer(i) => u64::try_from(i128::from(*i)).ok(),
        Value::Float(f) if *f >= 0.0 => Some(*f as u64),
        _ => None,
    }
}

pub fn get_i64(value: &Value, key: i64) -> Option<i64> {
    match map_get(value, key)? {
        Value::Integer(i) => i64::try_from(i128::from(*i)).ok(),
        Value::Float(f) => Some(*f as i64),
        _ => None,
    }
}

pub fn get_f64(value: &Value, key: i64) -> Option<f64> {
    match map_get(value, key)? {
        Value::Float(f) => Some(*f),
        Value::Integer(i) => Some(i128::from(*i) as f64),
        _ => None,
    }
}

pub fn get_bool(value: &Value, key: i64) -> Option<bool> {
    match map_get(value, key)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

pub fn get_text(value: &Value, key: i64) -> Option<String> {
    match map_get(value, key)? {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

pub fn get_bytes(value: &Value, key: i64) -> Option<Vec<u8>> {
    match map_get(value, key)? {
        Value::Bytes(b) => Some(b.clone()),
        Value::Text(s) => Some(s.as_bytes().to_vec()),
        Value::Array(items) => Some(
            items
                .iter()
                .filter_map(|v| match v {
                    Value::Integer(i) => u8::try_from(i128::from(*i)).ok(),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    }
}

/// A request from the hub: action + raw CBOR data + optional request ID.
#[derive(Clone, Debug)]
pub struct HubRequest {
    pub action: u8,
    pub data: Value,
    pub id: Option<u32>,
}

impl HubRequest {
    pub fn from_value(value: &Value) -> Option<Self> {
        let action = get_u64(value, 0).unwrap_or(0) as u8;
        let data = map_get(value, 1).cloned().unwrap_or(Value::Map(Vec::new()));
        let id = get_u64(value, 2).map(|v| v as u32);
        Some(Self { action, data, id })
    }

    pub fn encode(&self) -> Value {
        let mut pairs = vec![(0, int(self.action as i128))];
        if !matches!(self.data, Value::Map(ref m) if m.is_empty()) {
            pairs.push((1, self.data.clone()));
        }
        if let Some(id) = self.id {
            pairs.push((2, uint(id as u64)));
        }
        map(pairs)
    }
}

// ---------------------------------------------------------------------------
// Data request payloads
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct DataRequestOptions {
    pub cache_time_ms: u16,
    pub include_details: bool,
}

impl DataRequestOptions {
    pub fn from_value(value: &Value) -> Self {
        Self {
            cache_time_ms: get_u64(value, 0).unwrap_or(0) as u16,
            include_details: get_bool(value, 1).unwrap_or(false),
        }
    }
}

#[derive(Clone, Debug)]
pub struct FingerprintRequest {
    pub signature: Vec<u8>,
    pub need_sys_info: bool,
}

impl FingerprintRequest {
    pub fn from_value(value: &Value) -> Self {
        Self {
            signature: get_bytes(value, 0).unwrap_or_default(),
            need_sys_info: get_bool(value, 1).unwrap_or(false),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FingerprintResponse {
    pub fingerprint: String,
    pub hostname: String,
    pub port: String,
    pub name: String,
}

impl FingerprintResponse {
    pub fn to_value(&self) -> Value {
        let mut pairs = vec![(0, text(&self.fingerprint))];
        push_text(&mut pairs, 1, &self.hostname);
        push_text(&mut pairs, 2, &self.port);
        push_text(&mut pairs, 3, &self.name);
        map(pairs)
    }
}

// ---------------------------------------------------------------------------
// System / stats entities
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct WiFi {
    pub ssid: String,
    pub signal: Option<f64>,
    pub ap: bool,
    pub profile: String,
}

impl WiFi {
    pub fn to_value(&self) -> Value {
        let mut pairs = Vec::new();
        push_text(&mut pairs, 0, &self.ssid);
        if let Some(s) = self.signal {
            pairs.push((1, float(s)));
        }
        if self.ap {
            pairs.push((2, boolv(true)));
        }
        push_text(&mut pairs, 3, &self.profile);
        map(pairs)
    }
}

#[derive(Clone, Debug, Default)]
pub struct FsStats {
    pub root: bool,
    pub mountpoint: String,
    pub name: String,
    pub disk_total: f64,
    pub disk_used: f64,
    pub total_read: u64,
    pub total_write: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub disk_io_stats: [f64; 6],
    pub inodes_total: f64,
    pub inodes_used: f64,
}

impl FsStats {
    pub fn to_value(&self) -> Value {
        let mut pairs = vec![(0, float(self.disk_total)), (1, float(self.disk_used))];
        push_uint(&mut pairs, 9, self.total_read);
        push_uint(&mut pairs, 10, self.total_write);
        push_uint(&mut pairs, 6, self.disk_read_bytes);
        push_uint(&mut pairs, 7, self.disk_write_bytes);
        if self.disk_io_stats.iter().any(|v| *v != 0.0) {
            pairs.push((
                8,
                arr(self.disk_io_stats.iter().map(|v| float(*v)).collect()),
            ));
        }
        push_float(&mut pairs, 11, self.inodes_total);
        push_float(&mut pairs, 12, self.inodes_used);
        map(pairs)
    }
}

#[derive(Clone, Debug, Default)]
pub struct GPUData {
    pub name: String,
    /// Not encoded in GPUData; surfaced via Stats temperatures.
    pub temperature: f64,
    pub memory_used: f64,
    pub memory_total: f64,
    pub usage: f64,
    pub power: f64,
    pub engines: BTreeMap<String, f64>,
    pub power_pkg: f64,
}

impl GPUData {
    pub fn to_value(&self) -> Value {
        let mut pairs = vec![(0, text(&self.name))];
        push_float(&mut pairs, 1, self.memory_used);
        push_float(&mut pairs, 2, self.memory_total);
        push_float(&mut pairs, 3, self.usage);
        push_float(&mut pairs, 4, self.power);
        if !self.engines.is_empty() {
            pairs.push((
                5,
                Value::Map(
                    self.engines
                        .iter()
                        .map(|(k, v)| (text(k), float(*v)))
                        .collect(),
                ),
            ));
        }
        push_float(&mut pairs, 6, self.power_pkg);
        map(pairs)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ZfsPool {
    pub display_name: String,
    pub hide_usage: bool,
    pub hide_io: bool,
    pub raw: bool,
    pub total: f64,
    pub used: f64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub health: String,
}

impl ZfsPool {
    pub fn to_value(&self) -> Value {
        let mut pairs = vec![(0, float(self.total)), (1, float(self.used))];
        push_uint(&mut pairs, 2, self.read_bytes);
        push_uint(&mut pairs, 3, self.write_bytes);
        push_text(&mut pairs, 4, &self.health);
        if self.raw {
            pairs.push((5, boolv(true)));
        }
        if self.hide_usage {
            pairs.push((6, boolv(true)));
        }
        if self.hide_io {
            pairs.push((7, boolv(true)));
        }
        push_text(&mut pairs, 8, &self.display_name);
        map(pairs)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub cpu: f64,
    pub max_cpu: f64,
    pub mem: f64,
    pub max_mem: f64,
    pub mem_used: f64,
    pub mem_pct: f64,
    pub mem_buff_cache: f64,
    pub mem_zfs_arc: f64,
    pub swap: f64,
    pub swap_used: f64,
    pub disk_total: f64,
    pub disk_used: f64,
    pub disk_pct: f64,
    pub disk_read_ps: f64,
    pub disk_write_ps: f64,
    pub network_sent: f64,
    pub network_recv: f64,
    pub max_network_sent: f64,
    pub max_network_recv: f64,
    pub temperatures: BTreeMap<String, f64>,
    pub extra_fs: BTreeMap<String, FsStats>,
    pub gpu_data: BTreeMap<String, GPUData>,
    pub bandwidth: [u64; 2],
    pub max_bandwidth: [u64; 2],
    pub load_avg: [f64; 3],
    pub battery: [u8; 2],
    pub network_interfaces: BTreeMap<String, [u64; 4]>,
    pub disk_io: [u64; 2],
    pub max_disk_io: [u64; 2],
    pub cpu_breakdown: Vec<f64>,
    pub cpu_cores_usage: Vec<u8>,
    pub disk_io_stats: [f64; 6],
    pub max_disk_io_stats: [f64; 6],
    pub fans: BTreeMap<String, u16>,
    pub batteries: BTreeMap<String, u8>,
    pub zfs_pools: BTreeMap<String, ZfsPool>,
    pub disk_io_total: [u64; 2],
    pub wifi: BTreeMap<String, i8>,
    pub mem_bytes: [u64; 4],
    pub max_mem_bytes: u64,
    pub swap_bytes: [u64; 2],
    pub tcp_connections: [u32; 3],
    pub network_interface_errors: BTreeMap<String, [u64; 4]>,
    pub inodes_total: f64,
    pub inodes_used: f64,
    pub swap_io: Option<[u64; 2]>,
}

impl Stats {
    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = Vec::new();
        p.push((0, float(self.cpu)));
        p.push((2, float(self.mem)));
        p.push((3, float(self.mem_used)));
        p.push((4, float(self.mem_pct)));
        p.push((5, float(self.mem_buff_cache)));
        push_float(&mut p, 6, self.mem_zfs_arc);
        push_float(&mut p, 7, self.swap);
        push_float(&mut p, 8, self.swap_used);
        p.push((9, float(self.disk_total)));
        p.push((10, float(self.disk_used)));
        p.push((11, float(self.disk_pct)));
        push_float(&mut p, 12, self.disk_read_ps);
        push_float(&mut p, 13, self.disk_write_ps);
        push_float(&mut p, 16, self.network_sent);
        push_float(&mut p, 17, self.network_recv);
        if !self.temperatures.is_empty() {
            p.push((
                20,
                Value::Map(
                    self.temperatures
                        .iter()
                        .map(|(k, v)| (text(k), float(*v)))
                        .collect(),
                ),
            ));
        }
        if !self.extra_fs.is_empty() {
            p.push((
                21,
                Value::Map(
                    self.extra_fs
                        .iter()
                        .map(|(k, v)| (text(k), v.to_value()))
                        .collect(),
                ),
            ));
        }
        if !self.gpu_data.is_empty() {
            p.push((
                22,
                Value::Map(
                    self.gpu_data
                        .iter()
                        .map(|(k, v)| (text(k), v.to_value()))
                        .collect(),
                ),
            ));
        }
        if self.bandwidth != [0, 0] {
            p.push((
                26,
                arr(vec![uint(self.bandwidth[0]), uint(self.bandwidth[1])]),
            ));
        }
        p.push((28, arr(self.load_avg.iter().map(|v| float(*v)).collect())));
        if self.battery != [0, 0] {
            p.push((
                29,
                arr(vec![
                    int(self.battery[0] as i128),
                    int(self.battery[1] as i128),
                ]),
            ));
        }
        if !self.network_interfaces.is_empty() {
            p.push((
                31,
                Value::Map(
                    self.network_interfaces
                        .iter()
                        .map(|(k, v)| {
                            (
                                text(k),
                                arr(vec![uint(v[0]), uint(v[1]), uint(v[2]), uint(v[3])]),
                            )
                        })
                        .collect(),
                ),
            ));
        }
        if self.disk_io != [0, 0] {
            p.push((32, arr(vec![uint(self.disk_io[0]), uint(self.disk_io[1])])));
        }
        if !self.cpu_breakdown.is_empty() {
            p.push((
                33,
                arr(self.cpu_breakdown.iter().map(|v| float(*v)).collect()),
            ));
        }
        if !self.cpu_cores_usage.is_empty() {
            // Go's Uint8Slice uses the default CBOR encoding for []uint8,
            // which is a byte string.
            p.push((34, bytes(&self.cpu_cores_usage)));
        }
        if self.disk_io_stats.iter().any(|v| *v != 0.0) {
            p.push((
                35,
                arr(self.disk_io_stats.iter().map(|v| float(*v)).collect()),
            ));
        }
        if !self.fans.is_empty() {
            p.push((
                36,
                Value::Map(
                    self.fans
                        .iter()
                        .map(|(k, v)| (text(k), uint(*v as u64)))
                        .collect(),
                ),
            ));
        }
        if !self.batteries.is_empty() {
            p.push((
                37,
                Value::Map(
                    self.batteries
                        .iter()
                        .map(|(k, v)| (text(k), uint(*v as u64)))
                        .collect(),
                ),
            ));
        }
        if !self.zfs_pools.is_empty() {
            p.push((
                39,
                Value::Map(
                    self.zfs_pools
                        .iter()
                        .map(|(k, v)| (text(k), v.to_value()))
                        .collect(),
                ),
            ));
        }
        if self.disk_io_total != [0, 0] {
            p.push((
                38,
                arr(vec![
                    uint(self.disk_io_total[0]),
                    uint(self.disk_io_total[1]),
                ]),
            ));
        }
        if !self.wifi.is_empty() {
            p.push((
                40,
                Value::Map(
                    self.wifi
                        .iter()
                        .map(|(k, v)| (text(k), int(*v as i128)))
                        .collect(),
                ),
            ));
        }
        if self.mem_bytes != [0, 0, 0, 0] {
            p.push((41, arr(self.mem_bytes.iter().map(|v| uint(*v)).collect())));
        }
        if self.swap_bytes != [0, 0] {
            p.push((42, arr(self.swap_bytes.iter().map(|v| uint(*v)).collect())));
        }
        if self.tcp_connections != [0, 0, 0] {
            p.push((
                43,
                arr(self
                    .tcp_connections
                    .iter()
                    .map(|v| uint(*v as u64))
                    .collect()),
            ));
        }
        if !self.network_interface_errors.is_empty() {
            p.push((
                44,
                Value::Map(
                    self.network_interface_errors
                        .iter()
                        .map(|(k, v)| {
                            (
                                text(k),
                                arr(vec![uint(v[0]), uint(v[1]), uint(v[2]), uint(v[3])]),
                            )
                        })
                        .collect(),
                ),
            ));
        }
        push_float(&mut p, 45, self.inodes_total);
        push_float(&mut p, 46, self.inodes_used);
        if let Some(swap_io) = self.swap_io {
            p.push((47, arr(vec![uint(swap_io[0]), uint(swap_io[1])])));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Info {
    pub hostname: String,
    pub kernel_version: String,
    pub cores: i64,
    pub threads: i64,
    pub cpu_model: String,
    pub uptime: u64,
    pub cpu: f64,
    pub mem_pct: f64,
    pub disk_pct: f64,
    pub bandwidth: f64,
    pub agent_version: String,
    pub podman: bool,
    pub gpu_pct: f64,
    pub dashboard_temp: f64,
    pub os: u8,
    pub bandwidth_bytes: u64,
    pub load_avg: [f64; 3],
    pub connection_type: u8,
    pub extra_fs_pct: BTreeMap<String, f64>,
    pub services: Vec<u16>,
    pub battery: [u8; 2],
    pub root_disk_name: String,
    pub package_updates: Vec<u16>,
    pub wifi: BTreeMap<String, WiFi>,
    pub systemd_logs: bool,
    pub inodes_pct: f64,
    pub proxmox: Option<Vec<u16>>,
    pub proxmox_configured: bool,
}

impl Info {
    pub fn to_value(&self) -> Value {
        // Keys 0,1,2,4,11,14 (hostname, kernel, cores, cpu model,
        // podman, os) are deprecated in Info and moved to Details; the
        // Go agent leaves them empty, so they are not encoded here
        // either. Encoding them added ~100 bytes to every response.
        let mut p: Vec<(i64, Value)> = Vec::with_capacity(16);
        if self.threads != 0 {
            p.push((3, int(self.threads as i128)));
        }
        p.push((5, uint(self.uptime)));
        p.push((6, float(self.cpu)));
        p.push((7, float(self.mem_pct)));
        p.push((8, float(self.disk_pct)));
        p.push((9, float(self.bandwidth))); // deprecated, Go sends it unconditionally
        p.push((10, text(&self.agent_version)));
        push_float(&mut p, 12, self.gpu_pct);
        push_float(&mut p, 13, self.dashboard_temp);
        p.push((18, uint(self.bandwidth_bytes)));
        p.push((19, arr(self.load_avg.iter().map(|v| float(*v)).collect())));
        if self.connection_type != 0 {
            p.push((20, int(self.connection_type as i128)));
        }
        if !self.extra_fs_pct.is_empty() {
            p.push((
                21,
                Value::Map(
                    self.extra_fs_pct
                        .iter()
                        .map(|(k, v)| (text(k), float(*v)))
                        .collect(),
                ),
            ));
        }
        if !self.services.is_empty() {
            p.push((
                22,
                arr(self.services.iter().map(|v| uint(*v as u64)).collect()),
            ));
        }
        if self.battery != [0, 0] {
            p.push((
                23,
                arr(vec![
                    int(self.battery[0] as i128),
                    int(self.battery[1] as i128),
                ]),
            ));
        }
        push_text(&mut p, 24, &self.root_disk_name);
        if !self.package_updates.is_empty() {
            p.push((
                25,
                arr(self
                    .package_updates
                    .iter()
                    .map(|v| uint(*v as u64))
                    .collect()),
            ));
        }
        if !self.wifi.is_empty() {
            p.push((
                26,
                Value::Map(
                    self.wifi
                        .iter()
                        .map(|(k, v)| (text(k), v.to_value()))
                        .collect(),
                ),
            ));
        }
        if self.systemd_logs {
            p.push((27, boolv(true)));
        }
        push_float(&mut p, 31, self.inodes_pct);
        if let Some(proxmox) = &self.proxmox {
            if !proxmox.is_empty() {
                p.push((28, arr(proxmox.iter().map(|v| uint(*v as u64)).collect())));
            }
        }
        if self.proxmox_configured {
            p.push((29, boolv(true)));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Details {
    pub hostname: String,
    pub kernel: String,
    pub cores: i64,
    pub threads: i64,
    pub cpu_model: String,
    pub os: u8,
    pub os_name: String,
    pub arch: String,
    pub podman: bool,
    pub memory_total: u64,
    pub smart_interval_ns: i64,
    pub zfs_interval_ns: i64,
    pub sockets: i64,
}

impl Details {
    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = vec![
            (0, text(&self.hostname)),
            (2, int(self.cores as i128)),
            (3, int(self.threads as i128)),
            (4, text(&self.cpu_model)),
            (5, int(self.os as i128)),
            (6, text(&self.os_name)),
            (7, text(&self.arch)),
            (9, uint(self.memory_total)),
        ];
        push_text(&mut p, 1, &self.kernel);
        if self.podman {
            p.push((8, boolv(true)));
        }
        if self.smart_interval_ns != 0 {
            p.push((10, int(self.smart_interval_ns as i128)));
        }
        if self.zfs_interval_ns != 0 {
            p.push((11, int(self.zfs_interval_ns as i128)));
        }
        if self.sockets != 0 {
            p.push((12, int(self.sockets as i128)));
        }
        map(p)
    }
}

#[derive(Clone, Debug)]
pub struct ContainerStats {
    pub name: String,
    pub cpu: f64,
    pub mem: f64,
    pub network_sent: f64,
    pub network_recv: f64,
    pub bandwidth: [u64; 2],
    pub health: u8,
    pub status: String,
    pub id: String,
    pub image: String,
    pub ports: String,
    pub update_available: bool,
    pub stack: String,
    pub disk_io: Option<[u64; 2]>,
}

impl Default for ContainerStats {
    fn default() -> Self {
        Self {
            name: String::new(),
            cpu: 0.0,
            mem: 0.0,
            network_sent: 0.0,
            network_recv: 0.0,
            bandwidth: [0, 0],
            health: 0,
            status: String::new(),
            id: String::new(),
            image: String::new(),
            ports: String::new(),
            update_available: false,
            stack: String::new(),
            disk_io: None,
        }
    }
}

impl ContainerStats {
    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = vec![
            (0, text(&self.name)),
            (1, float(self.cpu)),
            (2, float(self.mem)),
        ];
        push_float(&mut p, 3, self.network_sent);
        push_float(&mut p, 4, self.network_recv);
        p.push((5, uint(self.health as u64)));
        p.push((6, text(&self.status)));
        p.push((7, text(&self.id)));
        p.push((8, text(&self.image)));
        if self.bandwidth != [0, 0] {
            p.push((
                9,
                arr(vec![uint(self.bandwidth[0]), uint(self.bandwidth[1])]),
            ));
        }
        // Ports has no omitempty tag in the Go struct and is always present.
        p.push((10, text(&self.ports)));
        if self.update_available {
            p.push((11, boolv(true)));
        }
        if !self.stack.is_empty() {
            p.push((12, text(&self.stack)));
        }
        if let Some(disk_io) = self.disk_io {
            p.push((13, arr(vec![uint(disk_io[0]), uint(disk_io[1])])));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SystemdService {
    pub name: String,
    pub state: u8,
    pub cpu: f64,
    pub mem: u64,
    pub mem_peak: u64,
    pub sub: u8,
    pub cpu_peak: f64,
}

impl SystemdService {
    pub fn to_value(&self) -> Value {
        map(vec![
            (0, text(&self.name)),
            (1, uint(self.state as u64)),
            (2, float(self.cpu)),
            (3, uint(self.mem)),
            (4, uint(self.mem_peak)),
            (5, uint(self.sub as u64)),
            (6, float(self.cpu_peak)),
        ])
    }
}

#[derive(Clone, Debug, Default)]
pub struct MonitorResult {
    pub avg_response: i64,
    pub avg_response_1h: i64,
    pub min_response: i64,
    pub min_response_1h: i64,
    pub max_response: i64,
    pub max_response_1h: i64,
    pub packet_loss: f64,
    pub packet_loss_1h: f64,
    pub last_probe_at: i64,
    pub sample_count: i64,
    pub total_count: i64,
    pub success_count: i64,
    pub response_sum: i64,
    pub cert_expires: Option<i64>,
    pub cert_issuer: Option<String>,
}

impl MonitorResult {
    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = Vec::new();
        if self.avg_response != 0 {
            p.push((0, int(self.avg_response as i128)));
        }
        if self.avg_response_1h != 0 {
            p.push((1, int(self.avg_response_1h as i128)));
        }
        if self.min_response != 0 {
            p.push((2, int(self.min_response as i128)));
        }
        if self.min_response_1h != 0 {
            p.push((3, int(self.min_response_1h as i128)));
        }
        if self.max_response != 0 {
            p.push((4, int(self.max_response as i128)));
        }
        if self.max_response_1h != 0 {
            p.push((5, int(self.max_response_1h as i128)));
        }
        if self.packet_loss != 0.0 {
            p.push((6, float(self.packet_loss)));
        }
        if self.packet_loss_1h != 0.0 {
            p.push((7, float(self.packet_loss_1h)));
        }
        p.push((8, int(self.last_probe_at as i128)));
        if self.sample_count != 0 {
            p.push((9, int(self.sample_count as i128)));
        }
        p.push((10, int(self.total_count as i128)));
        p.push((11, int(self.success_count as i128)));
        p.push((12, int(self.response_sum as i128)));
        if let Some(expires) = self.cert_expires {
            let mut cert = vec![(0, int(expires as i128))];
            if let Some(issuer) = &self.cert_issuer {
                if !issuer.is_empty() {
                    cert.push((1, text(issuer)));
                }
            }
            p.push((13, map(cert)));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SmartAttribute {
    pub id: u16,
    pub name: String,
    pub value: u16,
    pub worst: u16,
    pub threshold: u16,
    pub raw_value: u64,
    pub raw_string: String,
    pub when_failed: String,
}

impl SmartAttribute {
    pub fn to_value(&self) -> Value {
        let mut p = Vec::new();
        if self.id != 0 {
            p.push((0, uint(self.id as u64)));
        }
        p.push((1, text(&self.name)));
        if self.value != 0 {
            p.push((2, uint(self.value as u64)));
        }
        if self.worst != 0 {
            p.push((3, uint(self.worst as u64)));
        }
        if self.threshold != 0 {
            p.push((4, uint(self.threshold as u64)));
        }
        p.push((5, uint(self.raw_value)));
        push_text(&mut p, 6, &self.raw_string);
        push_text(&mut p, 7, &self.when_failed);
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SmartData {
    pub model_name: String,
    pub serial_number: String,
    pub firmware_version: String,
    pub capacity: u64,
    pub smart_status: String,
    pub disk_name: String,
    pub disk_type: String,
    pub temperature: u8,
    pub attributes: Vec<SmartAttribute>,
}

impl SmartData {
    pub fn to_value(&self) -> Value {
        let mut p = Vec::new();
        push_text(&mut p, 1, &self.model_name);
        push_text(&mut p, 2, &self.serial_number);
        push_text(&mut p, 3, &self.firmware_version);
        push_uint(&mut p, 4, self.capacity);
        push_text(&mut p, 5, &self.smart_status);
        push_text(&mut p, 6, &self.disk_name);
        push_text(&mut p, 7, &self.disk_type);
        if self.temperature != 0 {
            p.push((8, uint(self.temperature as u64)));
        }
        if !self.attributes.is_empty() {
            p.push((
                9,
                arr(self.attributes.iter().map(|a| a.to_value()).collect()),
            ));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct PackageUpdate {
    pub name: String,
    pub current: String,
    pub available: String,
    pub security: bool,
    pub phased: bool,
}

impl PackageUpdate {
    pub fn to_value(&self) -> Value {
        let mut p = vec![(0, text(&self.name))];
        push_text(&mut p, 1, &self.current);
        p.push((2, text(&self.available)));
        if self.security {
            p.push((3, boolv(true)));
        }
        if self.phased {
            p.push((4, boolv(true)));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct PackageUpdates {
    pub manager: String,
    pub checked_at: i64,
    pub security_known: bool,
    pub packages: Vec<PackageUpdate>,
}

impl PackageUpdates {
    pub fn to_value(&self) -> Value {
        let mut p = Vec::new();
        push_text(&mut p, 0, &self.manager);
        if self.checked_at != 0 {
            p.push((1, int(self.checked_at as i128)));
        }
        if self.security_known {
            p.push((2, boolv(true)));
        }
        if self.packages.is_empty() {
            p.push((3, Value::Null));
        } else {
            p.push((
                3,
                arr(self.packages.iter().map(|pkg| pkg.to_value()).collect()),
            ));
        }
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProxmoxGuest {
    pub vmid: u32,
    pub name: String,
    pub guest_type: String,
    pub status: String,
    pub cpu: f64,
    pub max_cpu: f64,
    pub mem: u64,
    pub max_mem: u64,
    pub disk: u64,
    pub max_disk: u64,
    pub net_io: [u64; 2],
    pub disk_io: [u64; 2],
    pub uptime: u64,
    pub tags: String,
    pub ha_state: String,
}

impl ProxmoxGuest {
    pub fn running(&self) -> bool {
        self.status == "running"
    }

    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = vec![
            (0, uint(self.vmid as u64)),
            (1, text(&self.name)),
            (2, text(&self.guest_type)),
            (3, text(&self.status)),
        ];
        push_float(&mut p, 4, self.cpu);
        push_float(&mut p, 5, self.max_cpu);
        push_uint(&mut p, 6, self.mem);
        push_uint(&mut p, 7, self.max_mem);
        push_uint(&mut p, 8, self.disk);
        push_uint(&mut p, 9, self.max_disk);
        if self.net_io != [0, 0] {
            p.push((10, arr(self.net_io.iter().map(|v| uint(*v)).collect())));
        }
        if self.disk_io != [0, 0] {
            p.push((11, arr(self.disk_io.iter().map(|v| uint(*v)).collect())));
        }
        push_uint(&mut p, 12, self.uptime);
        push_text(&mut p, 13, &self.tags);
        push_text(&mut p, 14, &self.ha_state);
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProxmoxGuestDetails {
    pub guest_type: String,
    pub status: Option<Vec<u8>>,
    pub config: Option<Vec<u8>>,
    pub config_error: String,
}

impl ProxmoxGuestDetails {
    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = vec![
            (0, text(&self.guest_type)),
            (
                1,
                match &self.status {
                    Some(status) => bytes(status),
                    None => Value::Null,
                },
            ),
            (
                2,
                match &self.config {
                    Some(config) => bytes(config),
                    None => Value::Null,
                },
            ),
        ];
        push_text(&mut p, 3, &self.config_error);
        map(p)
    }
}

#[derive(Clone, Debug, Default)]
pub struct CombinedData {
    pub stats: Stats,
    pub info: Info,
    pub containers: Option<Vec<ContainerStats>>,
    pub systemd_services: Vec<SystemdService>,
    pub details: Option<Details>,
    pub systemd_services_updated: bool,
    pub monitors: BTreeMap<String, MonitorResult>,
    pub proxmox: Vec<ProxmoxGuest>,
}

impl CombinedData {
    pub fn to_value(&self) -> Value {
        let mut p = vec![
            (0, self.stats.to_value()),
            (1, self.info.to_value()),
            (
                2,
                // Go sends null when Docker is unavailable, [] when it
                // is connected with no containers.
                match &self.containers {
                    Some(containers) => arr(containers.iter().map(|c| c.to_value()).collect()),
                    None => Value::Null,
                },
            ),
        ];
        if !self.systemd_services.is_empty() {
            p.push((
                3,
                arr(self.systemd_services.iter().map(|s| s.to_value()).collect()),
            ));
        }
        if let Some(details) = &self.details {
            p.push((4, details.to_value()));
        }
        if self.systemd_services_updated {
            p.push((5, boolv(true)));
        }
        p.push((
            6,
            Value::Map(
                self.monitors
                    .iter()
                    .map(|(k, v)| (text(k), v.to_value()))
                    .collect(),
            ),
        ));
        if !self.proxmox.is_empty() {
            p.push((7, arr(self.proxmox.iter().map(|g| g.to_value()).collect())));
        }
        map(p)
    }
}

type JsonMap = serde_json::Map<String, serde_json::Value>;

fn jput(map: &mut JsonMap, key: &str, value: serde_json::Value) {
    map.insert(key.to_string(), value);
}

fn jput_f64(map: &mut JsonMap, key: &str, value: f64) {
    if value != 0.0 {
        jput(map, key, serde_json::json!(value));
    }
}

fn jput_u64(map: &mut JsonMap, key: &str, value: u64) {
    if value != 0 {
        jput(map, key, serde_json::json!(value));
    }
}

fn jput_str(map: &mut JsonMap, key: &str, value: &str) {
    if !value.is_empty() {
        jput(map, key, serde_json::json!(value));
    }
}

fn jput_arr_u64<const N: usize>(map: &mut JsonMap, key: &str, value: [u64; N]) {
    if value.iter().any(|v| *v != 0) {
        jput(map, key, serde_json::json!(value.to_vec()));
    }
}

fn jput_arr_f64<const N: usize>(map: &mut JsonMap, key: &str, value: [f64; N]) {
    if value.iter().any(|v| *v != 0.0) {
        jput(map, key, serde_json::json!(value.to_vec()));
    }
}

impl WiFi {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput_str(&mut map, "s", &self.ssid);
        if let Some(signal) = self.signal {
            jput(&mut map, "r", serde_json::json!(signal));
        }
        if self.ap {
            jput(&mut map, "a", serde_json::json!(true));
        }
        serde_json::Value::Object(map)
    }
}

impl FsStats {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput(&mut map, "d", serde_json::json!(self.disk_total));
        jput(&mut map, "du", serde_json::json!(self.disk_used));
        jput_u64(&mut map, "tr", self.total_read);
        jput_u64(&mut map, "tw", self.total_write);
        jput(&mut map, "rb", serde_json::json!(self.disk_read_bytes));
        jput(&mut map, "wb", serde_json::json!(self.disk_write_bytes));
        jput_arr_f64(&mut map, "dios", self.disk_io_stats);
        jput_f64(&mut map, "it", self.inodes_total);
        jput_f64(&mut map, "iu", self.inodes_used);
        serde_json::Value::Object(map)
    }
}

impl GPUData {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput(&mut map, "n", serde_json::json!(self.name));
        jput_f64(&mut map, "mu", self.memory_used);
        jput_f64(&mut map, "mt", self.memory_total);
        jput(&mut map, "u", serde_json::json!(self.usage));
        jput_f64(&mut map, "p", self.power);
        if !self.engines.is_empty() {
            jput(&mut map, "e", serde_json::json!(self.engines));
        }
        jput_f64(&mut map, "pp", self.power_pkg);
        serde_json::Value::Object(map)
    }
}

impl ZfsPool {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput_str(&mut map, "n", &self.display_name);
        if self.hide_usage {
            jput(&mut map, "hu", serde_json::json!(true));
        }
        if self.hide_io {
            jput(&mut map, "hi", serde_json::json!(true));
        }
        if self.raw {
            jput(&mut map, "raw", serde_json::json!(true));
        }
        jput(&mut map, "d", serde_json::json!(self.total));
        jput(&mut map, "du", serde_json::json!(self.used));
        jput_u64(&mut map, "rb", self.read_bytes);
        jput_u64(&mut map, "wb", self.write_bytes);
        jput_str(&mut map, "h", &self.health);
        serde_json::Value::Object(map)
    }
}

impl Stats {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput(&mut map, "cpu", serde_json::json!(self.cpu));
        jput_f64(&mut map, "cpum", self.max_cpu);
        jput(&mut map, "m", serde_json::json!(self.mem));
        jput_f64(&mut map, "mm", self.max_mem);
        jput(&mut map, "mu", serde_json::json!(self.mem_used));
        jput(&mut map, "mp", serde_json::json!(self.mem_pct));
        jput(&mut map, "mb", serde_json::json!(self.mem_buff_cache));
        jput_f64(&mut map, "mz", self.mem_zfs_arc);
        jput_f64(&mut map, "s", self.swap);
        jput_f64(&mut map, "su", self.swap_used);
        jput(&mut map, "d", serde_json::json!(self.disk_total));
        jput(&mut map, "du", serde_json::json!(self.disk_used));
        jput(&mut map, "dp", serde_json::json!(self.disk_pct));
        jput_f64(&mut map, "dr", self.disk_read_ps);
        jput_f64(&mut map, "dw", self.disk_write_ps);
        jput_f64(&mut map, "ns", self.network_sent);
        jput_f64(&mut map, "nr", self.network_recv);
        jput_f64(&mut map, "nsm", self.max_network_sent);
        jput_f64(&mut map, "nrm", self.max_network_recv);
        if !self.temperatures.is_empty() {
            jput(&mut map, "t", serde_json::json!(self.temperatures));
        }
        if !self.extra_fs.is_empty() {
            let extra: JsonMap = self
                .extra_fs
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect();
            jput(&mut map, "efs", serde_json::Value::Object(extra));
        }
        if !self.gpu_data.is_empty() {
            let gpu: JsonMap = self
                .gpu_data
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect();
            jput(&mut map, "g", serde_json::Value::Object(gpu));
        }
        jput_arr_u64(&mut map, "b", self.bandwidth);
        jput_arr_u64(&mut map, "bm", self.max_bandwidth);
        jput(&mut map, "la", serde_json::json!(self.load_avg));
        if self.battery != [0, 0] {
            jput(&mut map, "bat", serde_json::json!(self.battery));
        }
        if !self.network_interfaces.is_empty() {
            jput(&mut map, "ni", serde_json::json!(self.network_interfaces));
        }
        jput_arr_u64(&mut map, "dio", self.disk_io);
        jput_arr_u64(&mut map, "diom", self.max_disk_io);
        if !self.cpu_breakdown.is_empty() {
            jput(&mut map, "cpub", serde_json::json!(self.cpu_breakdown));
        }
        if !self.cpu_cores_usage.is_empty() {
            jput(&mut map, "cpus", serde_json::json!(self.cpu_cores_usage));
        }
        jput_arr_f64(&mut map, "dios", self.disk_io_stats);
        jput_arr_f64(&mut map, "diosm", self.max_disk_io_stats);
        if !self.fans.is_empty() {
            jput(&mut map, "f", serde_json::json!(self.fans));
        }
        if !self.batteries.is_empty() {
            jput(&mut map, "bats", serde_json::json!(self.batteries));
        }
        if !self.zfs_pools.is_empty() {
            let pools: JsonMap = self
                .zfs_pools
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect();
            jput(&mut map, "z", serde_json::Value::Object(pools));
        }
        jput_arr_u64(&mut map, "diot", self.disk_io_total);
        if !self.wifi.is_empty() {
            jput(&mut map, "wf", serde_json::json!(self.wifi));
        }
        jput_arr_u64(&mut map, "mem", self.mem_bytes);
        jput_u64(&mut map, "memm", self.max_mem_bytes);
        jput_arr_u64(&mut map, "swap", self.swap_bytes);
        if self.tcp_connections != [0, 0, 0] {
            jput(&mut map, "tcp", serde_json::json!(self.tcp_connections));
        }
        if !self.network_interface_errors.is_empty() {
            jput(
                &mut map,
                "nie",
                serde_json::json!(self.network_interface_errors),
            );
        }
        jput_f64(&mut map, "it", self.inodes_total);
        jput_f64(&mut map, "iu", self.inodes_used);
        if let Some(swap_io) = self.swap_io {
            jput(&mut map, "swio", serde_json::json!(swap_io));
        }
        serde_json::Value::Object(map)
    }
}

impl Info {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        if self.threads != 0 {
            jput(&mut map, "t", serde_json::json!(self.threads));
        }
        jput(&mut map, "u", serde_json::json!(self.uptime));
        jput(&mut map, "cpu", serde_json::json!(self.cpu));
        jput(&mut map, "mp", serde_json::json!(self.mem_pct));
        jput(&mut map, "dp", serde_json::json!(self.disk_pct));
        jput_f64(&mut map, "b", self.bandwidth);
        jput(&mut map, "v", serde_json::json!(self.agent_version));
        jput_f64(&mut map, "g", self.gpu_pct);
        jput_f64(&mut map, "dt", self.dashboard_temp);
        jput(&mut map, "bb", serde_json::json!(self.bandwidth_bytes));
        jput(&mut map, "la", serde_json::json!(self.load_avg));
        if self.connection_type != 0 {
            jput(&mut map, "ct", serde_json::json!(self.connection_type));
        }
        if !self.extra_fs_pct.is_empty() {
            jput(&mut map, "efs", serde_json::json!(self.extra_fs_pct));
        }
        if !self.services.is_empty() {
            jput(&mut map, "sv", serde_json::json!(self.services));
        }
        if self.battery != [0, 0] {
            jput(&mut map, "bat", serde_json::json!(self.battery));
        }
        jput_str(&mut map, "rdn", &self.root_disk_name);
        if !self.package_updates.is_empty() {
            jput(&mut map, "pu", serde_json::json!(self.package_updates));
        }
        if !self.wifi.is_empty() {
            let wifi: JsonMap = self
                .wifi
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect();
            jput(&mut map, "wf", serde_json::Value::Object(wifi));
        }
        if self.systemd_logs {
            jput(&mut map, "jl", serde_json::json!(true));
        }
        if let Some(proxmox) = &self.proxmox {
            if !proxmox.is_empty() {
                jput(&mut map, "pve", serde_json::json!(proxmox));
            }
        }
        if self.proxmox_configured {
            jput(&mut map, "pvc", serde_json::json!(true));
        }
        jput_f64(&mut map, "ip", self.inodes_pct);
        jput(&mut map, "bs", serde_json::json!(0));
        jput(&mut map, "br", serde_json::json!(0));
        serde_json::Value::Object(map)
    }
}

impl Details {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "Hostname": self.hostname,
            "Kernel": self.kernel,
            "Cores": self.cores,
            "Threads": self.threads,
            "CpuModel": self.cpu_model,
            "Os": self.os,
            "OsName": self.os_name,
            "Arch": self.arch,
            "Podman": self.podman,
            "MemoryTotal": self.memory_total,
            "SmartInterval": self.smart_interval_ns,
            "ZfsInterval": self.zfs_interval_ns,
            "Sockets": self.sockets,
        })
    }
}

impl ContainerStats {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput(&mut map, "n", serde_json::json!(self.name));
        jput(&mut map, "c", serde_json::json!(self.cpu));
        jput(&mut map, "m", serde_json::json!(self.mem));
        jput_f64(&mut map, "ns", self.network_sent);
        jput_f64(&mut map, "nr", self.network_recv);
        jput_arr_u64(&mut map, "b", self.bandwidth);
        if let Some(disk_io) = self.disk_io {
            jput(&mut map, "d", serde_json::json!(disk_io));
        }
        if self.update_available {
            jput(&mut map, "u", serde_json::json!(true));
        }
        serde_json::Value::Object(map)
    }
}

impl SystemdService {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "n": self.name,
            "s": self.state,
            "c": self.cpu,
            "m": self.mem,
            "mp": self.mem_peak,
            "ss": self.sub,
            "cp": self.cpu_peak,
        })
    }
}

impl MonitorResult {
    fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput(
            &mut map,
            "AvgResponse",
            serde_json::json!(self.avg_response),
        );
        jput(
            &mut map,
            "AvgResponse1h",
            serde_json::json!(self.avg_response_1h),
        );
        jput(
            &mut map,
            "MinResponse",
            serde_json::json!(self.min_response),
        );
        jput(
            &mut map,
            "MinResponse1h",
            serde_json::json!(self.min_response_1h),
        );
        jput(
            &mut map,
            "MaxResponse",
            serde_json::json!(self.max_response),
        );
        jput(
            &mut map,
            "MaxResponse1h",
            serde_json::json!(self.max_response_1h),
        );
        jput(&mut map, "PacketLoss", serde_json::json!(self.packet_loss));
        jput(
            &mut map,
            "PacketLoss1h",
            serde_json::json!(self.packet_loss_1h),
        );
        jput(
            &mut map,
            "LastProbeAt",
            serde_json::json!(self.last_probe_at),
        );
        jput(
            &mut map,
            "SampleCount",
            serde_json::json!(self.sample_count),
        );
        jput(&mut map, "TotalCount", serde_json::json!(self.total_count));
        jput(
            &mut map,
            "SuccessCount",
            serde_json::json!(self.success_count),
        );
        jput(
            &mut map,
            "ResponseSum",
            serde_json::json!(self.response_sum),
        );
        if let Some(expires) = self.cert_expires {
            let mut cert = JsonMap::new();
            jput(&mut cert, "expires", serde_json::json!(expires));
            if let Some(issuer) = &self.cert_issuer {
                jput_str(&mut cert, "issuer", issuer);
            }
            jput(&mut map, "Cert", serde_json::Value::Object(cert));
        } else {
            jput(&mut map, "Cert", serde_json::Value::Null);
        }
        serde_json::Value::Object(map)
    }
}

impl CombinedData {
    pub fn to_json(&self) -> serde_json::Value {
        let mut map = JsonMap::new();
        jput(&mut map, "stats", self.stats.to_json());
        jput(&mut map, "info", self.info.to_json());
        match &self.containers {
            Some(containers) => jput(
                &mut map,
                "container",
                serde_json::Value::Array(containers.iter().map(|c| c.to_json()).collect()),
            ),
            None => jput(&mut map, "container", serde_json::Value::Null),
        }
        if !self.systemd_services.is_empty() {
            jput(
                &mut map,
                "systemd",
                serde_json::Value::Array(
                    self.systemd_services.iter().map(|s| s.to_json()).collect(),
                ),
            );
        }
        match &self.details {
            Some(details) => jput(&mut map, "Details", details.to_json()),
            None => jput(&mut map, "Details", serde_json::Value::Null),
        }
        if self.systemd_services_updated {
            jput(&mut map, "systemdUpdated", serde_json::json!(true));
        }
        let monitors: JsonMap = self
            .monitors
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        jput(&mut map, "Monitors", serde_json::Value::Object(monitors));
        serde_json::Value::Object(map)
    }
}

// ---------------------------------------------------------------------------
// Agent response wrapper
// ---------------------------------------------------------------------------

/// Payload kinds and corresponding legacy typed fields in `AgentResponse`.
#[derive(Clone, Debug)]
pub enum ResponsePayload {
    SystemData(CombinedData),
    /// Pre-encoded CBOR CombinedData, served from the stats cache so
    /// repeated GetData requests skip the Value tree build + encode.
    EncodedSystemData(Vec<u8>),
    Fingerprint(FingerprintResponse),
    Text(String),
    SmartData {
        data: BTreeMap<String, SmartData>,
        complete: bool,
    },
    ServiceInfo(Value),
    Generic(Value),
}

#[derive(Clone, Debug)]
pub struct AgentResponse {
    pub id: Option<u32>,
    pub payload: ResponsePayload,
    pub error: Option<String>,
}

impl AgentResponse {
    pub fn from_payload(payload: ResponsePayload, id: Option<u32>) -> Self {
        Self {
            id,
            payload,
            error: None,
        }
    }

    pub fn from_error(message: impl Into<String>, id: Option<u32>) -> Self {
        Self {
            id,
            payload: ResponsePayload::Generic(Value::Null),
            error: Some(message.into()),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut p: Vec<(i64, Value)> = Vec::new();
        if let Some(id) = self.id {
            p.push((0, uint(id as u64)));
        }
        if let Some(error) = &self.error {
            p.push((3, text(error)));
        } else {
            match &self.payload {
                ResponsePayload::SystemData(data) => p.push((1, data.to_value())),
                // Encoded payloads are spliced in by encode(); to_value
                // is only a fallback and decodes the bytes back.
                ResponsePayload::EncodedSystemData(bytes) => {
                    p.push((1, decode_value(bytes).unwrap_or(Value::Null)))
                }
                ResponsePayload::Fingerprint(fp) => p.push((2, fp.to_value())),
                ResponsePayload::Text(s) => p.push((4, text(s))),
                ResponsePayload::SmartData { data, complete } => {
                    p.push((
                        5,
                        Value::Map(data.iter().map(|(k, v)| (text(k), v.to_value())).collect()),
                    ));
                    if *complete {
                        p.push((8, boolv(true)));
                    }
                }
                ResponsePayload::ServiceInfo(info) => p.push((6, info.clone())),
                ResponsePayload::Generic(data) => p.push((7, data.clone())),
            }
        }
        map(p)
    }

    /// Encode the response, splicing pre-encoded system data in
    /// without decoding/re-encoding it.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.error.is_none() {
            if let ResponsePayload::EncodedSystemData(bytes) = &self.payload {
                let mut out = Vec::with_capacity(bytes.len() + 8);
                match self.id {
                    Some(id) => {
                        out.push(0xa2); // map(2)
                        out.push(0x00);
                        encode_uint(&mut out, id as u64);
                        out.push(0x01);
                    }
                    None => {
                        out.push(0xa1); // map(1)
                        out.push(0x01);
                    }
                }
                out.extend_from_slice(bytes);
                return Ok(out);
            }
        }
        encode_value(&self.to_value())
    }
}

fn encode_uint(out: &mut Vec<u8>, v: u64) {
    if v < 24 {
        out.push(v as u8);
    } else if v <= u8::MAX as u64 {
        out.push(0x18);
        out.push(v as u8);
    } else if v <= u16::MAX as u64 {
        out.push(0x19);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else if v <= u32::MAX as u64 {
        out.push(0x1a);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    } else {
        out.push(0x1b);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

// ---------------------------------------------------------------------------
// Request payload helpers (container/systemd/monitor/zfs/package)
// ---------------------------------------------------------------------------

pub fn request_container_id(value: &Value) -> Option<String> {
    get_text(value, 0)
}

pub fn request_service_name(value: &Value) -> Option<String> {
    get_text(value, 0)
}

pub fn request_zfs_force(value: &Value) -> bool {
    get_bool(value, 0).unwrap_or(false)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitorConfig {
    pub id: String,
    pub target: String,
    pub protocol: String,
    pub port: u16,
    pub interval: u16,
    pub server: String,
    pub skip_tls_verify: bool,
    pub ip_version: u8,
    pub status_codes: String,
}

impl MonitorConfig {
    pub fn from_value(value: &Value) -> Self {
        Self {
            id: get_text(value, 0).unwrap_or_default(),
            target: get_text(value, 1).unwrap_or_default(),
            protocol: get_text(value, 2).unwrap_or_default(),
            port: get_u64(value, 3).unwrap_or(0) as u16,
            interval: get_u64(value, 4).unwrap_or(0) as u16,
            server: get_text(value, 5).unwrap_or_default(),
            skip_tls_verify: get_bool(value, 6).unwrap_or(false),
            ip_version: get_u64(value, 7).unwrap_or(0) as u8,
            status_codes: get_text(value, 8).unwrap_or_default(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MonitorSyncRequest {
    pub action: u8,
    pub config: MonitorConfig,
    pub configs: Vec<MonitorConfig>,
    pub run_now: bool,
}

impl MonitorSyncRequest {
    pub fn from_value(value: &Value) -> Self {
        let configs = match map_get(value, 2) {
            Some(Value::Array(items)) => items.iter().map(MonitorConfig::from_value).collect(),
            _ => Vec::new(),
        };
        Self {
            action: get_u64(value, 0).unwrap_or(0) as u8,
            config: map_get(value, 1)
                .map(MonitorConfig::from_value)
                .unwrap_or_default(),
            configs,
            run_now: get_bool(value, 3).unwrap_or(false),
        }
    }
}

pub fn duration_millis(d: std::time::Duration) -> i64 {
    d.as_nanos() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_request_roundtrip() {
        let req = HubRequest {
            action: ACTION_GET_DATA,
            data: map(vec![(0, uint(60_000)), (1, boolv(true))]),
            id: Some(7),
        };
        let bytes = encode_value(&req.encode()).unwrap();
        let decoded = decode_value(&bytes).unwrap();
        let parsed = HubRequest::from_value(&decoded).unwrap();
        assert_eq!(parsed.action, ACTION_GET_DATA);
        assert_eq!(parsed.id, Some(7));
        let opts = DataRequestOptions::from_value(&parsed.data);
        assert_eq!(opts.cache_time_ms, 60_000);
        assert!(opts.include_details);
    }

    #[test]
    fn legacy_json_shape() {
        let mut data = CombinedData::default();
        data.stats.cpu = 12.5;
        data.stats.swap = 1.0;
        data.info.agent_version = "0.22.0".into();
        data.info.connection_type = CONNECTION_TYPE_SSH;
        data.info.hostname = "host".into();
        let json = data.to_json();
        assert_eq!(json["stats"]["cpu"], serde_json::json!(12.5));
        assert_eq!(json["stats"]["s"], serde_json::json!(1.0));
        assert_eq!(json["stats"]["la"], serde_json::json!([0.0, 0.0, 0.0]));
        assert!(json["stats"].get("t").is_none());
        assert_eq!(json["info"]["v"], serde_json::json!("0.22.0"));
        assert_eq!(json["info"]["ct"], serde_json::json!(1));
        assert_eq!(json["info"]["bs"], serde_json::json!(0));
        assert!(json["info"].get("h").is_none());
        assert!(json["info"].get("b").is_none());
        assert_eq!(json["container"], serde_json::Value::Null);
        assert_eq!(json["Details"], serde_json::Value::Null);
        assert_eq!(json["Monitors"], serde_json::json!({}));
        assert!(json.get("systemd").is_none());
    }

    #[test]
    fn package_updates_empty_packages_is_null() {
        let value = PackageUpdates::default().to_value();
        assert_eq!(map_get(&value, 3), Some(&Value::Null));
    }

    #[test]
    fn agent_response_uses_legacy_fields_for_compat() {
        let fp = FingerprintResponse {
            fingerprint: "abc".into(),
            ..Default::default()
        };
        let resp = AgentResponse::from_payload(ResponsePayload::Fingerprint(fp), Some(1));
        let value = resp.to_value();
        assert_eq!(get_u64(&value, 0), Some(1));
        let nested = map_get(&value, 2).unwrap();
        assert_eq!(get_text(nested, 0).as_deref(), Some("abc"));
    }

    #[test]
    fn encoded_system_data_splices_identically() {
        let data = CombinedData {
            info: Info {
                agent_version: "0.21.2".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let bytes = encode_value(&data.to_value()).unwrap();
        for id in [None, Some(1), Some(300), Some(70000)] {
            let plain = AgentResponse::from_payload(ResponsePayload::SystemData(data.clone()), id)
                .encode()
                .unwrap();
            let spliced =
                AgentResponse::from_payload(ResponsePayload::EncodedSystemData(bytes.clone()), id)
                    .encode()
                    .unwrap();
            assert_eq!(plain, spliced, "id {id:?}");
        }
    }

    #[test]
    fn proxmox_guest_and_details_encoding() {
        let guest = ProxmoxGuest {
            vmid: 100,
            name: "vm".into(),
            guest_type: "qemu".into(),
            status: "running".into(),
            cpu: 25.0,
            max_cpu: 4.0,
            mem: 1024,
            max_mem: 4096,
            max_disk: 8192,
            net_io: [10, 20],
            uptime: 3600,
            tags: "a;b".into(),
            ha_state: "started".into(),
            ..Default::default()
        };
        let value = guest.to_value();
        assert_eq!(get_u64(&value, 0), Some(100));
        assert_eq!(get_text(&value, 1).as_deref(), Some("vm"));
        assert_eq!(get_text(&value, 2).as_deref(), Some("qemu"));
        assert_eq!(get_text(&value, 3).as_deref(), Some("running"));
        assert_eq!(get_f64(&value, 4), Some(25.0));
        assert_eq!(get_f64(&value, 5), Some(4.0));
        assert_eq!(get_u64(&value, 6), Some(1024));
        assert_eq!(get_u64(&value, 7), Some(4096));
        assert!(map_get(&value, 8).is_none());
        assert_eq!(get_u64(&value, 9), Some(8192));
        assert!(matches!(map_get(&value, 10), Some(Value::Array(items)) if items.len() == 2));
        assert!(map_get(&value, 11).is_none());
        assert_eq!(get_u64(&value, 12), Some(3600));
        assert_eq!(get_text(&value, 13).as_deref(), Some("a;b"));
        assert_eq!(get_text(&value, 14).as_deref(), Some("started"));

        let details = ProxmoxGuestDetails {
            guest_type: "qemu".into(),
            status: Some(br#"{"status":"running"}"#.to_vec()),
            config: None,
            config_error: "denied".into(),
        };
        let value = details.to_value();
        assert_eq!(get_text(&value, 0).as_deref(), Some("qemu"));
        assert_eq!(
            map_get(&value, 1),
            Some(&Value::Bytes(br#"{"status":"running"}"#.to_vec()))
        );
        assert_eq!(map_get(&value, 2), Some(&Value::Null));
        assert_eq!(get_text(&value, 3).as_deref(), Some("denied"));

        let data = CombinedData {
            info: Info {
                proxmox: Some(vec![0, 0]),
                proxmox_configured: true,
                ..Default::default()
            },
            proxmox: vec![guest],
            ..Default::default()
        };
        let value = data.to_value();
        let info = map_get(&value, 1).unwrap();
        assert!(matches!(map_get(info, 28), Some(Value::Array(items)) if items.len() == 2));
        assert_eq!(map_get(info, 29), Some(&Value::Bool(true)));
        assert!(matches!(map_get(&value, 7), Some(Value::Array(items)) if items.len() == 1));

        let empty = CombinedData::default().to_value();
        assert!(map_get(&empty, 7).is_none());
        let info = map_get(&empty, 1).unwrap();
        assert!(map_get(info, 28).is_none());
        assert!(map_get(info, 29).is_none());
    }

    #[test]
    fn combined_data_contains_required_maps() {
        let data = CombinedData {
            info: Info {
                agent_version: "0.21.2".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let value = data.to_value();
        assert!(map_get(&value, 0).is_some());
        assert!(map_get(&value, 1).is_some());
        assert!(matches!(map_get(&value, 2), Some(Value::Null)));
        assert!(matches!(map_get(&value, 6), Some(Value::Map(_))));
    }

    #[test]
    fn stats_v022_keys_omitzero_and_present_zero() {
        let empty = Stats::default().to_value();
        for key in [43, 44, 45, 46, 47] {
            assert!(map_get(&empty, key).is_none(), "key {key}");
        }
        let stats = Stats {
            tcp_connections: [22, 4, 43],
            network_interface_errors: BTreeMap::from([("eth0".to_string(), [0, 3, 1, 2])]),
            inodes_total: 1000.0,
            inodes_used: 250.0,
            swap_io: Some([0, 0]),
            ..Default::default()
        };
        let value = stats.to_value();
        assert_eq!(
            map_get(&value, 43),
            Some(&arr(vec![uint(22), uint(4), uint(43)]))
        );
        assert_eq!(
            map_get(&value, 44),
            Some(&Value::Map(vec![(
                text("eth0"),
                arr(vec![uint(0), uint(3), uint(1), uint(2)])
            )]))
        );
        assert_eq!(map_get(&value, 45), Some(&float(1000.0)));
        assert_eq!(map_get(&value, 46), Some(&float(250.0)));
        assert_eq!(map_get(&value, 47), Some(&arr(vec![uint(0), uint(0)])));
        let fs = FsStats {
            inodes_total: 1000.0,
            inodes_used: 250.0,
            ..Default::default()
        }
        .to_value();
        assert_eq!(map_get(&fs, 11), Some(&float(1000.0)));
        assert_eq!(map_get(&fs, 12), Some(&float(250.0)));
        let info = Info {
            inodes_pct: 25.0,
            ..Default::default()
        }
        .to_value();
        assert_eq!(map_get(&info, 31), Some(&float(25.0)));
        assert!(map_get(&Info::default().to_value(), 31).is_none());
        let wifi = WiFi {
            ssid: "HomeNet".into(),
            signal: Some(-65.0),
            ap: true,
            profile: "Home".into(),
        }
        .to_value();
        assert_eq!(map_get(&wifi, 2), Some(&boolv(true)));
        assert_eq!(map_get(&wifi, 3), Some(&text("Home")));
    }
}
