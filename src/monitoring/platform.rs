use crate::wire::WiFi;
use std::collections::BTreeMap;
use std::sync::Mutex;
use sysinfo::{
    Components, CpuRefreshKind, Disks, MemoryRefreshKind, Networks, RefreshKind, System,
};

pub struct PlatformDisk {
    pub name: String,
    pub mountpoint: String,
    pub fstype: String,
    pub total: u64,
    pub available: u64,
    pub read_total: u64,
    pub write_total: u64,
}

fn system() -> &'static Mutex<System> {
    static SYSTEM: std::sync::OnceLock<Mutex<System>> = std::sync::OnceLock::new();
    SYSTEM.get_or_init(|| {
        Mutex::new(System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        ))
    })
}

pub fn cpu_usage() -> (f64, Vec<u8>) {
    let mut sys = system().lock().unwrap();
    sys.refresh_cpu_usage();
    let total = sys.global_cpu_usage() as f64;
    let cores = sys
        .cpus()
        .iter()
        .map(|c| c.cpu_usage().round().clamp(0.0, 255.0) as u8)
        .collect();
    (total, cores)
}

pub fn cpu_brand() -> String {
    let sys = system().lock().unwrap();
    sys.cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_default()
}

pub fn cpu_counts() -> (i64, i64) {
    let sys = system().lock().unwrap();
    let logical = sys.cpus().len() as i64;
    let physical = System::physical_core_count()
        .map(|c| c as i64)
        .unwrap_or(logical);
    (physical, logical)
}

pub fn memory() -> Option<(u64, u64, u64, u64, u64)> {
    let mut sys = system().lock().unwrap();
    sys.refresh_memory();
    let total = sys.total_memory();
    if total == 0 {
        return None;
    }
    let used = sys.used_memory().min(total);
    let cache_buff = total
        .saturating_sub(used)
        .saturating_sub(sys.free_memory());
    Some((total, used, cache_buff, sys.total_swap(), sys.used_swap()))
}

pub fn memory_total() -> u64 {
    memory().map(|m| m.0).unwrap_or(0)
}

pub fn disks() -> Vec<PlatformDisk> {
    let disks = Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .map(|d| {
            let usage = d.usage();
            PlatformDisk {
                name: d.name().to_string_lossy().to_string(),
                mountpoint: d.mount_point().to_string_lossy().to_string(),
                fstype: d.file_system().to_string_lossy().to_string(),
                total: d.total_space(),
                available: d.available_space(),
                read_total: usage.total_read_bytes,
                write_total: usage.total_written_bytes,
            }
        })
        .collect()
}

pub fn networks() -> BTreeMap<String, (u64, u64, [u64; 4])> {
    let networks = Networks::new_with_refreshed_list();
    networks
        .list()
        .iter()
        .map(|(name, data)| {
            (
                name.clone(),
                (
                    data.total_transmitted(),
                    data.total_received(),
                    [
                        data.total_errors_on_transmitted(),
                        data.total_errors_on_received(),
                        0,
                        0,
                    ],
                ),
            )
        })
        .collect()
}

pub fn temperatures() -> BTreeMap<String, f64> {
    let components = Components::new_with_refreshed_list();
    let mut out = BTreeMap::new();
    for component in components.list() {
        if let Some(temp) = component.temperature() {
            let temp = temp as f64;
            if temp > 0.0 && temp < 200.0 {
                let label = component.label().trim().to_ascii_lowercase().replace(' ', "_");
                if !label.is_empty() {
                    out.insert(label, crate::config::round_two(temp));
                }
            }
        }
    }
    out
}

pub fn load_average() -> [f64; 3] {
    let load = System::load_average();
    [
        crate::config::round_two(load.one),
        crate::config::round_two(load.five),
        crate::config::round_two(load.fifteen),
    ]
}

pub fn uptime() -> u64 {
    System::uptime()
}

pub fn hostname() -> String {
    System::host_name().unwrap_or_default()
}

pub fn os_name() -> String {
    #[cfg(target_os = "macos")]
    {
        let version = System::os_version().unwrap_or_default();
        if version.is_empty() {
            return "macOS".to_string();
        }
        return format!("macOS {version}");
    }
    #[cfg(target_os = "windows")]
    {
        let name = System::long_os_version()
            .or_else(System::name)
            .unwrap_or_default();
        return name.replace("Microsoft ", "");
    }
}

pub fn kernel_version() -> String {
    #[cfg(target_os = "windows")]
    {
        return System::os_version()
            .or_else(System::kernel_version)
            .unwrap_or_default();
    }
    #[cfg(target_os = "macos")]
    {
        return System::kernel_version().unwrap_or_default();
    }
}

pub fn arch() -> String {
    let arch = System::cpu_arch();
    if arch.is_empty() {
        std::env::consts::ARCH.to_string()
    } else {
        arch
    }
}

pub fn host_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains("IOPlatformUUID") {
                if let Some(value) = line.split('"').nth(3) {
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        return windows_host_id();
    }
}

#[cfg(target_os = "windows")]
fn windows_host_id() -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };
    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0".encode_utf16().collect();
    let name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();
    unsafe {
        let mut key = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return None;
        }
        let mut kind = 0u32;
        let mut buf = [0u16; 128];
        let mut len = (buf.len() * 2) as u32;
        let rc = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null(),
            &mut kind,
            buf.as_mut_ptr() as *mut u8,
            &mut len,
        );
        RegCloseKey(key);
        if rc != 0 || kind != REG_SZ {
            return None;
        }
        let units = (len as usize / 2).min(buf.len());
        let value = String::from_utf16_lossy(&buf[..units])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    }
}

pub fn battery() -> (BTreeMap<String, u8>, [u8; 2]) {
    #[cfg(target_os = "macos")]
    {
        return macos_battery();
    }
    #[cfg(target_os = "windows")]
    {
        return windows_battery();
    }
}

#[cfg(target_os = "macos")]
fn macos_battery() -> (BTreeMap<String, u8>, [u8; 2]) {
    let empty = (BTreeMap::new(), [0, 0]);
    let Ok(out) = std::process::Command::new("ioreg")
        .args(["-n", "AppleSmartBattery", "-r", "-a"])
        .output()
    else {
        return empty;
    };
    if out.stdout.is_empty() {
        return empty;
    }
    let text: String = String::from_utf8_lossy(&out.stdout)
        .chars()
        .map(|c| if c.is_control() && c != '\n' && c != '\t' { ' ' } else { c })
        .collect();
    parse_macos_battery(&text).unwrap_or(empty)
}

fn plist_int(text: &str, key: &str) -> Option<i64> {
    let marker = format!("<key>{key}</key>");
    let rest = &text[text.find(&marker)? + marker.len()..];
    let start = rest.find("<integer>")? + "<integer>".len();
    let end = rest[start..].find("</integer>")? + start;
    rest[start..end].trim().parse().ok()
}

fn plist_bool(text: &str, key: &str) -> bool {
    let marker = format!("<key>{key}</key>");
    let Some(pos) = text.find(&marker) else {
        return false;
    };
    let rest = text[pos + marker.len()..].trim_start();
    rest.starts_with("<true/>")
}

fn parse_macos_battery(text: &str) -> Option<(BTreeMap<String, u8>, [u8; 2])> {
    let current = plist_int(text, "CurrentCapacity")?;
    let max = plist_int(text, "MaxCapacity")?;
    if max <= 0 {
        return None;
    }
    let percent = (current as f64 / max as f64 * 100.0).clamp(0.0, 100.0) as u8;
    let state = if !plist_bool(text, "ExternalConnected") {
        4
    } else if plist_bool(text, "IsCharging") {
        3
    } else if current == 0 {
        1
    } else if !plist_bool(text, "FullyCharged") {
        5
    } else {
        2
    };
    let mut map = BTreeMap::new();
    map.insert("Primary".to_string(), percent);
    Some((map, [percent, state]))
}

#[cfg(target_os = "windows")]
fn windows_battery() -> (BTreeMap<String, u8>, [u8; 2]) {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let empty = (BTreeMap::new(), [0, 0]);
    let mut status = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut status) } == 0 {
        return empty;
    }
    if status.BatteryFlag == 128 || status.BatteryFlag == 255 || status.BatteryLifePercent > 100 {
        return empty;
    }
    let percent = status.BatteryLifePercent;
    let state = if status.BatteryFlag & 8 != 0 {
        3
    } else if status.ACLineStatus == 0 {
        4
    } else if percent == 0 {
        1
    } else if percent >= 100 {
        2
    } else {
        5
    };
    let mut map = BTreeMap::new();
    map.insert("Primary".to_string(), percent);
    (map, [percent, state])
}

pub fn wifi() -> BTreeMap<String, WiFi> {
    #[cfg(target_os = "macos")]
    {
        return macos_wifi();
    }
    #[cfg(target_os = "windows")]
    {
        return windows_wifi();
    }
}

#[cfg(target_os = "macos")]
fn macos_wifi() -> BTreeMap<String, WiFi> {
    const SCRIPT: &str = "ObjC.import('CoreWLAN');\nvar result = {};\nvar interfaces = $.CWWiFiClient.sharedWiFiClient.interfaces;\nif (interfaces) {\n for (var i = 0; i < interfaces.count; i++) {\n  var iface = interfaces.objectAtIndex(i);\n  if (!iface.powerOn || Number(iface.interfaceMode) !== 1) continue;\n  var name = ObjC.unwrap(iface.interfaceName);\n  if (!name) continue;\n  var reading = {};\n  var ssid = ObjC.unwrap(iface.ssid);\n  if (ssid) reading.s = ssid;\n  var signal = Number(iface.rssiValue);\n  if (signal >= -150 && signal < 0) reading.r = signal;\n  result[name] = reading;\n }\n}\nJSON.stringify(result);";
    let Ok(out) = std::process::Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", SCRIPT])
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()
    else {
        return BTreeMap::new();
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return BTreeMap::new();
    };
    let mut result = BTreeMap::new();
    if let Some(map) = value.as_object() {
        for (name, reading) in map {
            result.insert(
                name.clone(),
                WiFi {
                    ssid: reading
                        .get("s")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    signal: reading.get("r").and_then(|v| v.as_f64()),
                    ap: false,
                    profile: String::new(),
                },
            );
        }
    }
    result
}

#[cfg(target_os = "windows")]
fn windows_wifi() -> BTreeMap<String, WiFi> {
    use windows_sys::core::GUID;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToAlias,
    };
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_intf_opcode_current_connection, wlan_intf_opcode_rssi, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
    };
    let mut result = BTreeMap::new();
    unsafe {
        let mut version = 0u32;
        let mut handle = std::ptr::null_mut();
        if WlanOpenHandle(2, std::ptr::null(), &mut version, &mut handle) != 0 {
            return result;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(handle, std::ptr::null(), &mut list) != 0 || list.is_null() {
            WlanCloseHandle(handle, std::ptr::null());
            return result;
        }
        let count = (*list).dwNumberOfItems.min(1024) as usize;
        let interfaces = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), count);
        for iface in interfaces {
            if iface.isState != 1 {
                continue;
            }
            let mut reading = WiFi::default();
            let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut size = 0u32;
            if WlanQueryInterface(
                handle,
                &iface.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                std::ptr::null(),
                &mut size,
                &mut data,
                std::ptr::null_mut(),
            ) == 0
                && !data.is_null()
            {
                if size as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                    let conn = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                    if conn.isState == 1 {
                        let ssid_len =
                            (conn.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize).min(32);
                        let ssid_bytes =
                            &conn.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len];
                        reading.ssid = String::from_utf8_lossy(ssid_bytes).trim().to_string();
                        let profile = utf16_string(&conn.strProfileName);
                        if profile != reading.ssid {
                            reading.profile = profile;
                        }
                    }
                }
                WlanFreeMemory(data);
            }
            let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut size = 0u32;
            if WlanQueryInterface(
                handle,
                &iface.InterfaceGuid,
                wlan_intf_opcode_rssi,
                std::ptr::null(),
                &mut size,
                &mut data,
                std::ptr::null_mut(),
            ) == 0
                && !data.is_null()
            {
                if size >= 4 {
                    let signal = *(data as *const i32) as f64;
                    if (-150.0..0.0).contains(&signal) {
                        reading.signal = Some(signal);
                    }
                }
                WlanFreeMemory(data);
            }
            result.insert(interface_name(&iface.InterfaceGuid), reading);
        }
        WlanFreeMemory(list as *const core::ffi::c_void);
        WlanCloseHandle(handle, std::ptr::null());

        fn interface_name(guid: &GUID) -> String {
            let mut luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH =
                unsafe { std::mem::zeroed() };
            if unsafe { ConvertInterfaceGuidToLuid(guid, &mut luid) } == 0 {
                let mut alias = [0u16; 257];
                if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) }
                    == 0
                {
                    let name = utf16_string(&alias);
                    if !name.is_empty() {
                        return name;
                    }
                }
            }
            format!(
                "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
                guid.data1,
                guid.data2,
                guid.data3,
                guid.data4[0],
                guid.data4[1],
                guid.data4[2],
                guid.data4[3],
                guid.data4[4],
                guid.data4[5],
                guid.data4[6],
                guid.data4[7]
            )
        }
    }
    result
}

#[cfg(target_os = "windows")]
fn utf16_string(units: &[u16]) -> String {
    let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end]).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_battery_plist() {
        let text = "<plist><array><dict><key>CurrentCapacity</key><integer>50</integer><key>MaxCapacity</key><integer>100</integer><key>ExternalConnected</key><true/><key>IsCharging</key><true/></dict></array></plist>";
        let (map, primary) = parse_macos_battery(text).unwrap();
        assert_eq!(map["Primary"], 50);
        assert_eq!(primary, [50, 3]);
    }
}
