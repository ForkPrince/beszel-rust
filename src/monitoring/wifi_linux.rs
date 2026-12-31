//! Station Wi-Fi collection over nl80211 generic netlink, matching the Go
//! agent: no `iw` binary is required, so this works in the Docker image and
//! on minimal installs where `iw` is absent.

use crate::wire::WiFi;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;

const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_GET_STATION: u8 = 17;
const NL80211_CMD_GET_SCAN: u8 = 32;

const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_STA_INFO: u16 = 21;
const NL80211_ATTR_BSS: u16 = 47;

const NL80211_IFTYPE_STATION: u32 = 2;
const NL80211_IFTYPE_AP: u32 = 3;

const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_STATUS: u16 = 9;
const NL80211_BSS_STATUS_ASSOCIATED: u32 = 1;

const NL80211_STA_INFO_SIGNAL: u16 = 7;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;

const NETLINK_GENERIC: i32 = 16;
const COLLECT_TIMEOUT: Duration = Duration::from_secs(2);

struct Interface {
    index: u32,
    name: String,
    iftype: u32,
}

struct Bss {
    ssid: String,
    bssid: Vec<u8>,
    associated: bool,
}

/// Returns station readings plus the AP interface names from the same
/// inventory query. `None` readings mean the nl80211 inventory was unusable
/// (no wireless device, no family, enumeration failed or empty), in which
/// case the caller may fall back to `iw`/`/proc` and AP discovery. A usable
/// inventory that finds no associated station returns an empty map, so a
/// disconnected interface is never resurrected by a fallback.
pub fn collect() -> (Option<BTreeMap<String, WiFi>>, Option<Vec<String>>) {
    if !has_wireless_device() {
        return (None, None);
    }
    let deadline = Instant::now() + COLLECT_TIMEOUT;
    let Some(mut client) = Client::new(deadline) else {
        return (None, None);
    };
    let Some(interfaces) = client.interfaces() else {
        return (None, None);
    };
    if interfaces.is_empty() {
        return (None, None);
    }
    let mut aps = Vec::new();
    let mut readings = BTreeMap::new();
    for iface in &interfaces {
        if Instant::now() >= deadline {
            break;
        }
        if iface.iftype == NL80211_IFTYPE_AP {
            aps.push(iface.name.clone());
        }
        if iface.iftype != NL80211_IFTYPE_STATION {
            continue;
        }
        // GET_SCAN reads the kernel BSS cache without triggering a scan;
        // only the associated status proves a current connection.
        let Some(bss) = client.associated_bss(iface.index) else {
            continue;
        };
        let mut reading = WiFi {
            ssid: bss.ssid,
            ..Default::default()
        };
        // Station statistics may need permissions a default container lacks;
        // keep the association even when RSSI cannot be read, and never
        // substitute the cached scan signal, which may be arbitrarily old.
        if !bss.bssid.is_empty() {
            if let Some(signal) = client.station_signal(iface.index, &bss.bssid) {
                if (-150.0..0.0).contains(&signal) {
                    reading.signal = Some(signal);
                }
            }
        }
        readings.insert(iface.name.clone(), reading);
    }
    (Some(readings), Some(aps))
}

/// Gates nl80211 access: resolving the family while cfg80211 is not loaded
/// makes the kernel run modprobe on hosts without wireless hardware. Not
/// cached, so devices registered after startup are still picked up.
fn has_wireless_device() -> bool {
    std::fs::read_dir("/sys/class/ieee80211")
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
}

struct Client {
    fd: i32,
    family_id: u16,
    family_version: u8,
    seq: u32,
    deadline: Instant,
}

impl Drop for Client {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl Client {
    fn new(deadline: Instant) -> Option<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return None;
        }
        let mut client = Self {
            fd,
            family_id: 0,
            family_version: 1,
            seq: 0,
            deadline,
        };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        let bound = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if bound < 0 {
            return None;
        }
        let mut attrs = Vec::new();
        push_attr(&mut attrs, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        let replies = client.request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, NLM_F_REQUEST, &attrs)?;
        let (_, reply) = replies.first()?;
        for (kind, value) in parse_attrs(reply) {
            match kind {
                CTRL_ATTR_FAMILY_ID if value.len() >= 2 => {
                    client.family_id = u16::from_ne_bytes([value[0], value[1]]);
                }
                CTRL_ATTR_VERSION if value.len() >= 4 => {
                    client.family_version = u32::from_ne_bytes(value[..4].try_into().ok()?) as u8;
                }
                _ => {}
            }
        }
        if client.family_id == 0 {
            return None;
        }
        Some(client)
    }

    fn interfaces(&mut self) -> Option<Vec<Interface>> {
        let replies = self.request(
            self.family_id,
            NL80211_CMD_GET_INTERFACE,
            self.family_version,
            NLM_F_REQUEST | NLM_F_DUMP,
            &[],
        )?;
        let mut interfaces = Vec::new();
        for (_, attrs) in &replies {
            if let Some(iface) = parse_interface(attrs) {
                interfaces.push(iface);
            }
        }
        Some(interfaces)
    }

    fn associated_bss(&mut self, ifindex: u32) -> Option<Bss> {
        let mut attrs = Vec::new();
        push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        let replies = self.request(
            self.family_id,
            NL80211_CMD_GET_SCAN,
            self.family_version,
            NLM_F_REQUEST | NLM_F_DUMP,
            &attrs,
        )?;
        for (_, reply) in &replies {
            for (kind, value) in parse_attrs(reply) {
                if kind == NL80211_ATTR_BSS {
                    if let Some(bss) = parse_bss(value) {
                        if bss.associated {
                            return Some(bss);
                        }
                    }
                }
            }
        }
        None
    }

    fn station_signal(&mut self, ifindex: u32, mac: &[u8]) -> Option<f64> {
        let mut attrs = Vec::new();
        push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        push_attr(&mut attrs, NL80211_ATTR_MAC, mac);
        let replies = self.request(
            self.family_id,
            NL80211_CMD_GET_STATION,
            self.family_version,
            NLM_F_REQUEST,
            &attrs,
        )?;
        let (_, reply) = replies.first()?;
        parse_station_signal(reply)
    }

    /// Sends one generic netlink request and collects its replies until
    /// NLMSG_DONE (dump) or the first reply (single response). A kernel
    /// error returns None, except that a dump which already produced
    /// replies keeps them.
    fn request(
        &mut self,
        family_id: u16,
        cmd: u8,
        version: u8,
        flags: u16,
        attrs: &[u8],
    ) -> Option<Vec<(u8, Vec<u8>)>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let mut msg = Vec::with_capacity(20 + attrs.len());
        let len = (16 + 4 + attrs.len()) as u32;
        msg.extend_from_slice(&len.to_ne_bytes());
        msg.extend_from_slice(&family_id.to_ne_bytes());
        msg.extend_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.push(cmd);
        msg.push(version);
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(attrs);
        let sent =
            unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
        if sent < 0 {
            return None;
        }
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let mut replies = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let remaining = self.deadline.checked_duration_since(Instant::now())?;
            let timeout = libc::timeval {
                tv_sec: remaining.as_secs() as _,
                tv_usec: remaining.subsec_micros() as _,
            };
            unsafe {
                libc::setsockopt(
                    self.fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &timeout as *const libc::timeval as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as u32,
                );
            }
            let received =
                unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if received <= 0 {
                return if replies.is_empty() {
                    None
                } else {
                    Some(replies)
                };
            }
            let mut offset = 0usize;
            let total = received as usize;
            while offset + 16 <= total {
                let msg_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
                if msg_len < 16 || offset + msg_len > total {
                    return if replies.is_empty() {
                        None
                    } else {
                        Some(replies)
                    };
                }
                let msg_type = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().ok()?);
                let msg_seq = u32::from_ne_bytes(buf[offset + 8..offset + 12].try_into().ok()?);
                let payload = &buf[offset + 16..offset + msg_len];
                offset += (msg_len + 3) & !3;
                if msg_seq != seq {
                    continue;
                }
                match msg_type {
                    NLMSG_DONE => return Some(replies),
                    NLMSG_ERROR => {
                        let errno = if payload.len() >= 4 {
                            i32::from_ne_bytes(payload[..4].try_into().ok()?)
                        } else {
                            -1
                        };
                        if errno == 0 {
                            return Some(replies);
                        }
                        return if replies.is_empty() {
                            None
                        } else {
                            Some(replies)
                        };
                    }
                    _ => {
                        if payload.len() >= 4 {
                            replies.push((payload[0], payload[4..].to_vec()));
                            if !dump {
                                return Some(replies);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn push_attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = (4 + value.len()) as u16;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn parse_attrs(mut data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    while data.len() >= 4 {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        let kind = u16::from_ne_bytes([data[2], data[3]]) & 0x3fff;
        if len < 4 || len > data.len() {
            break;
        }
        attrs.push((kind, &data[4..len]));
        let advance = (len + 3) & !3;
        if advance >= data.len() {
            break;
        }
        data = &data[advance..];
    }
    attrs
}

fn attr_u32(value: &[u8]) -> Option<u32> {
    value
        .get(..4)
        .map(|bytes| u32::from_ne_bytes(bytes.try_into().unwrap()))
}

fn parse_interface(attrs: &[u8]) -> Option<Interface> {
    let mut index = 0;
    let mut name = String::new();
    let mut iftype = 0;
    for (kind, value) in parse_attrs(attrs) {
        match kind {
            NL80211_ATTR_IFINDEX => index = attr_u32(value).unwrap_or(0),
            NL80211_ATTR_IFNAME => {
                let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
                name = String::from_utf8_lossy(&value[..end]).to_string();
            }
            NL80211_ATTR_IFTYPE => iftype = attr_u32(value).unwrap_or(0),
            _ => {}
        }
    }
    if name.is_empty() {
        return None;
    }
    Some(Interface {
        index,
        name,
        iftype,
    })
}

fn parse_bss(attrs: &[u8]) -> Option<Bss> {
    let mut bssid = Vec::new();
    let mut ssid = String::new();
    let mut associated = false;
    for (kind, value) in parse_attrs(attrs) {
        match kind {
            NL80211_BSS_BSSID => bssid = value.to_vec(),
            NL80211_BSS_INFORMATION_ELEMENTS => ssid = ssid_from_ies(value),
            NL80211_BSS_STATUS => {
                associated = attr_u32(value) == Some(NL80211_BSS_STATUS_ASSOCIATED);
            }
            _ => {}
        }
    }
    Some(Bss {
        ssid,
        bssid,
        associated,
    })
}

/// SSID is information element 0. Non-UTF-8 SSIDs are omitted: 802.11
/// permits arbitrary octets, but CBOR text strings require UTF-8, and
/// metadata must never invalidate the whole response.
fn ssid_from_ies(mut ies: &[u8]) -> String {
    while ies.len() >= 2 {
        let (id, len) = (ies[0], ies[1] as usize);
        if ies.len() < 2 + len {
            break;
        }
        if id == 0 {
            return std::str::from_utf8(&ies[2..2 + len])
                .unwrap_or_default()
                .to_string();
        }
        ies = &ies[2 + len..];
    }
    String::new()
}

fn parse_station_signal(attrs: &[u8]) -> Option<f64> {
    for (kind, value) in parse_attrs(attrs) {
        if kind == NL80211_ATTR_STA_INFO {
            for (nested_kind, nested_value) in parse_attrs(value) {
                if nested_kind == NL80211_STA_INFO_SIGNAL && !nested_value.is_empty() {
                    return Some(nested_value[0] as i8 as f64);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_attr(&mut out, kind, value);
        out
    }

    #[test]
    fn interface_attrs() {
        let mut attrs = attr(NL80211_ATTR_IFINDEX, &7u32.to_ne_bytes());
        attrs.extend(attr(NL80211_ATTR_IFNAME, b"wlan0\0"));
        attrs.extend(attr(
            NL80211_ATTR_IFTYPE,
            &NL80211_IFTYPE_STATION.to_ne_bytes(),
        ));
        let iface = parse_interface(&attrs).unwrap();
        assert_eq!(iface.index, 7);
        assert_eq!(iface.name, "wlan0");
        assert_eq!(iface.iftype, NL80211_IFTYPE_STATION);
        assert!(parse_interface(&attr(NL80211_ATTR_IFINDEX, &7u32.to_ne_bytes())).is_none());
    }

    #[test]
    fn bss_attrs_and_ssid_ie() {
        let ies = [0u8, 7, b'H', b'o', b'm', b'e', b'N', b'e', b't', 1, 1, 0x82];
        let mut bss = attr(NL80211_BSS_BSSID, &[1, 2, 3, 4, 5, 6]);
        bss.extend(attr(NL80211_BSS_INFORMATION_ELEMENTS, &ies));
        bss.extend(attr(
            NL80211_BSS_STATUS,
            &NL80211_BSS_STATUS_ASSOCIATED.to_ne_bytes(),
        ));
        let parsed = parse_bss(&bss).unwrap();
        assert_eq!(parsed.ssid, "HomeNet");
        assert_eq!(parsed.bssid, vec![1, 2, 3, 4, 5, 6]);
        assert!(parsed.associated);
        // Non-UTF-8 SSID is omitted, not lossy-converted.
        assert_eq!(ssid_from_ies(&[0, 3, b'a', 0xff, b'b']), "");
        // Truncated IE does not panic.
        assert_eq!(ssid_from_ies(&[0, 9, b'a']), "");
    }

    #[test]
    fn station_signal_nested() {
        let inner = attr(NL80211_STA_INFO_SIGNAL, &[(-52i8) as u8]);
        // Nested attributes may carry the NLA_F_NESTED flag bit.
        let outer = attr(NL80211_ATTR_STA_INFO | 0x8000, &inner);
        assert_eq!(parse_station_signal(&outer), Some(-52.0));
        assert_eq!(parse_station_signal(&[]), None);
    }
}
