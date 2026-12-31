//! Minimal D-Bus client for talking to systemd on the system bus.
//!
//! The Go agent uses go-systemd over D-Bus; the Docker images ship no
//! `systemctl`, so shelling out cannot work in the documented container
//! deployment. This is just enough of the wire protocol for method calls
//! with signature/variant encoding and decoding, bounds-checked so a
//! malformed reply is an error, never a panic. No new dependency.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_MESSAGE: usize = 32 * 1024 * 1024;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Str(String),
    Array(Vec<Value>),
    Struct(Vec<Value>),
    Dict(Vec<(Value, Value)>),
    Variant(Box<Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            Value::Variant(v) => v.as_str(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::U64(n) => Some(*n),
            Value::I64(n) => u64::try_from(*n).ok(),
            Value::Variant(v) => v.as_u64(),
            _ => None,
        }
    }

    pub fn unwrap_variant(&self) -> &Value {
        match self {
            Value::Variant(v) => v.unwrap_variant(),
            v => v,
        }
    }

    /// Native JSON form, matching what Go's map[string]any marshals to:
    /// numbers keep their type, structs become arrays, string-keyed
    /// dicts become objects.
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value as Json;
        match self {
            Value::Bool(b) => Json::Bool(*b),
            Value::I64(n) => Json::Number((*n).into()),
            Value::U64(n) => Json::Number((*n).into()),
            Value::F64(f) => serde_json::Number::from_f64(*f)
                .map(Json::Number)
                .unwrap_or(Json::Null),
            Value::Str(s) => Json::String(s.clone()),
            Value::Array(items) | Value::Struct(items) => {
                Json::Array(items.iter().map(Value::to_json).collect())
            }
            Value::Dict(pairs) => {
                if pairs.iter().all(|(k, _)| matches!(k, Value::Str(_))) {
                    Json::Object(
                        pairs
                            .iter()
                            .map(|(k, v)| (k.as_str().unwrap_or_default().to_string(), v.to_json()))
                            .collect(),
                    )
                } else {
                    Json::Array(
                        pairs
                            .iter()
                            .map(|(k, v)| Json::Array(vec![k.to_json(), v.to_json()]))
                            .collect(),
                    )
                }
            }
            Value::Variant(v) => v.to_json(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Type {
    Byte,
    Bool,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F64,
    Str,
    ObjectPath,
    Signature,
    UnixFd,
    Array(Box<Type>),
    Struct(Vec<Type>),
    Dict(Box<Type>, Box<Type>),
    Variant,
}

impl Type {
    fn alignment(&self) -> usize {
        match self {
            Type::Byte | Type::Signature | Type::Variant => 1,
            Type::I16 | Type::U16 => 2,
            Type::Bool | Type::I32 | Type::U32 | Type::Str | Type::ObjectPath | Type::UnixFd => 4,
            Type::Array(_) => 4,
            Type::I64 | Type::U64 | Type::F64 | Type::Struct(_) | Type::Dict(..) => 8,
        }
    }

}

fn parse_signature(sig: &str) -> Result<Vec<Type>, String> {
    fn parse_one(chars: &[u8], pos: &mut usize, depth: usize) -> Result<Type, String> {
        if depth > MAX_DEPTH {
            return Err("signature nested too deep".into());
        }
        let c = *chars.get(*pos).ok_or("truncated signature")?;
        *pos += 1;
        Ok(match c {
            b'y' => Type::Byte,
            b'b' => Type::Bool,
            b'n' => Type::I16,
            b'q' => Type::U16,
            b'i' => Type::I32,
            b'u' => Type::U32,
            b'x' => Type::I64,
            b't' => Type::U64,
            b'd' => Type::F64,
            b's' => Type::Str,
            b'o' => Type::ObjectPath,
            b'g' => Type::Signature,
            b'h' => Type::UnixFd,
            b'v' => Type::Variant,
            b'a' => Type::Array(Box::new(parse_one(chars, pos, depth + 1)?)),
            b'(' => {
                let mut fields = Vec::new();
                while chars.get(*pos) != Some(&b')') {
                    fields.push(parse_one(chars, pos, depth + 1)?);
                }
                *pos += 1;
                if fields.is_empty() {
                    return Err("empty struct in signature".into());
                }
                Type::Struct(fields)
            }
            b'{' => {
                let key = parse_one(chars, pos, depth + 1)?;
                let value = parse_one(chars, pos, depth + 1)?;
                if chars.get(*pos) != Some(&b'}') {
                    return Err("unterminated dict entry in signature".into());
                }
                *pos += 1;
                Type::Dict(Box::new(key), Box::new(value))
            }
            _ => return Err(format!("unknown signature type {:?}", c as char)),
        })
    }
    let chars = sig.as_bytes();
    let mut pos = 0;
    let mut types = Vec::new();
    while pos < chars.len() {
        types.push(parse_one(chars, &mut pos, 0)?);
    }
    Ok(types)
}

fn pad_to(buf: &mut Vec<u8>, alignment: usize) {
    let rem = buf.len() % alignment;
    if rem != 0 {
        buf.resize(buf.len() + (alignment - rem), 0);
    }
}

fn encode(buf: &mut Vec<u8>, ty: &Type, value: &Value) -> Result<(), String> {
    pad_to(buf, ty.alignment());
    match (ty, value) {
        (Type::Byte, Value::U64(n)) => buf.push(*n as u8),
        (Type::Bool, Value::Bool(b)) => buf.extend_from_slice(&(*b as u32).to_le_bytes()),
        (Type::I16, Value::I64(n)) => buf.extend_from_slice(&(*n as i16).to_le_bytes()),
        (Type::U16, Value::U64(n)) => buf.extend_from_slice(&(*n as u16).to_le_bytes()),
        (Type::I32, Value::I64(n)) => buf.extend_from_slice(&(*n as i32).to_le_bytes()),
        (Type::U32 | Type::UnixFd, Value::U64(n)) => {
            buf.extend_from_slice(&(*n as u32).to_le_bytes())
        }
        (Type::I64, Value::I64(n)) => buf.extend_from_slice(&n.to_le_bytes()),
        (Type::U64, Value::U64(n)) => buf.extend_from_slice(&n.to_le_bytes()),
        (Type::F64, Value::F64(f)) => buf.extend_from_slice(&f.to_le_bytes()),
        (Type::Str | Type::ObjectPath, Value::Str(s)) => {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        (Type::Signature, Value::Str(s)) => {
            if s.len() > 255 {
                return Err("signature too long".into());
            }
            buf.push(s.len() as u8);
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        (Type::Array(inner), Value::Array(items)) => {
            // Length covers the elements only, after element alignment.
            let len_pos = buf.len();
            buf.extend_from_slice(&[0; 4]);
            pad_to(buf, inner.alignment());
            let start = buf.len();
            for item in items {
                encode(buf, inner, item)?;
            }
            let len = (buf.len() - start) as u32;
            buf[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
        }
        (Type::Array(inner), Value::Dict(pairs)) => {
            let len_pos = buf.len();
            buf.extend_from_slice(&[0; 4]);
            pad_to(buf, inner.alignment());
            let start = buf.len();
            for (k, v) in pairs {
                encode(buf, inner, &Value::Struct(vec![k.clone(), v.clone()]))?;
            }
            let len = (buf.len() - start) as u32;
            buf[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
        }
        (Type::Struct(fields), Value::Struct(items)) => {
            if fields.len() != items.len() {
                return Err("struct field count mismatch".into());
            }
            for (field, item) in fields.iter().zip(items) {
                encode(buf, field, item)?;
            }
        }
        (Type::Dict(k, v), Value::Struct(items)) if items.len() == 2 => {
            encode(buf, k, &items[0])?;
            encode(buf, v, &items[1])?;
        }
        (Type::Variant, Value::Variant(inner)) => {
            let sig = value_signature(inner)?;
            encode(buf, &Type::Signature, &Value::Str(sig))?;
            let ty = parse_signature(&value_signature(inner)?)?;
            encode(buf, &ty[0], inner)?;
        }
        _ => return Err(format!("value {value:?} does not match type {ty:?}")),
    }
    Ok(())
}

/// Signature of a value for variant encoding. Only the shapes this
/// client sends (strings in header fields) need to be exact.
fn value_signature(value: &Value) -> Result<String, String> {
    Ok(match value {
        Value::Bool(_) => "b".into(),
        Value::I64(_) => "x".into(),
        Value::U64(_) => "t".into(),
        Value::F64(_) => "d".into(),
        Value::Str(_) => "s".into(),
        Value::Variant(inner) => {
            let _ = inner;
            "v".into()
        }
        Value::Array(items) => {
            let inner = items.first().map(value_signature).transpose()?;
            format!("a{}", inner.as_deref().unwrap_or("s"))
        }
        Value::Struct(items) => format!(
            "({})",
            items
                .iter()
                .map(value_signature)
                .collect::<Result<String, _>>()?
        ),
        Value::Dict(pairs) => match pairs.first() {
            Some((k, v)) => format!("a{{{}{}}}", value_signature(k)?, value_signature(v)?),
            None => "a{sv}".into(),
        },
    })
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn align(&mut self, alignment: usize) -> Result<(), String> {
        let rem = self.pos % alignment;
        if rem != 0 {
            self.pos += alignment - rem;
        }
        if self.pos > self.data.len() {
            return Err("truncated message".into());
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("message too large")?;
        let slice = self.data.get(self.pos..end).ok_or("truncated message")?;
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        if self.take(1)? != [0] {
            return Err("string not NUL-terminated".into());
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| "invalid UTF-8 string".into())
    }

    fn decode(&mut self, ty: &Type, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("value nested too deep".into());
        }
        self.align(ty.alignment())?;
        Ok(match ty {
            Type::Byte => Value::U64(self.take(1)?[0] as u64),
            Type::Bool => Value::Bool(self.u32()? != 0),
            Type::I16 => Value::I64(i16::from_le_bytes(self.take(2)?.try_into().unwrap()) as i64),
            Type::U16 => Value::U64(u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64),
            Type::I32 => Value::I64(i32::from_le_bytes(self.take(4)?.try_into().unwrap()) as i64),
            Type::U32 | Type::UnixFd => Value::U64(self.u32()? as u64),
            Type::I64 => Value::I64(i64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            Type::U64 => Value::U64(u64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            Type::F64 => Value::F64(f64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            Type::Str | Type::ObjectPath => Value::Str(self.string()?),
            Type::Signature => {
                let len = self.take(1)?[0] as usize;
                let bytes = self.take(len)?;
                if self.take(1)? != [0] {
                    return Err("signature not NUL-terminated".into());
                }
                Value::Str(
                    String::from_utf8(bytes.to_vec())
                        .map_err(|_| "invalid UTF-8 signature".to_string())?,
                )
            }
            Type::Array(inner) => {
                let len = self.u32()? as usize;
                self.align(inner.alignment())?;
                let end = self.pos.checked_add(len).ok_or("message too large")?;
                if end > self.data.len() {
                    return Err("array overruns message".into());
                }
                if let Type::Dict(k, v) = &**inner {
                    let mut pairs = Vec::new();
                    while self.pos < end {
                        self.align(8)?;
                        let key = self.decode(k, depth + 1)?;
                        let value = self.decode(v, depth + 1)?;
                        pairs.push((key, value));
                    }
                    if self.pos != end {
                        return Err("array length mismatch".into());
                    }
                    Value::Dict(pairs)
                } else {
                    let mut items = Vec::new();
                    while self.pos < end {
                        items.push(self.decode(inner, depth + 1)?);
                    }
                    if self.pos != end {
                        return Err("array length mismatch".into());
                    }
                    Value::Array(items)
                }
            }
            Type::Struct(fields) => {
                let mut items = Vec::with_capacity(fields.len());
                for field in fields {
                    items.push(self.decode(field, depth + 1)?);
                }
                Value::Struct(items)
            }
            Type::Dict(k, v) => {
                let key = self.decode(k, depth + 1)?;
                let value = self.decode(v, depth + 1)?;
                Value::Struct(vec![key, value])
            }
            Type::Variant => {
                let sig = match self.decode(&Type::Signature, depth + 1)? {
                    Value::Str(s) => s,
                    _ => unreachable!(),
                };
                let types = parse_signature(&sig)?;
                if types.len() != 1 {
                    return Err("variant signature must hold one type".into());
                }
                Value::Variant(Box::new(self.decode(&types[0], depth + 1)?))
            }
        })
    }
}

struct Message {
    msg_type: u8,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    signature: String,
    body: Vec<u8>,
    body_offset: usize,
}

impl Message {
    fn values(&self) -> Result<Vec<Value>, String> {
        let types = parse_signature(&self.signature)?;
        // Body starts 8-aligned in the message, so decoding it with the
        // header length as the initial offset keeps alignment honest.
        let mut padded = vec![0u8; self.body_offset];
        padded.extend_from_slice(&self.body);
        let mut decoder = Decoder {
            data: &padded,
            pos: self.body_offset,
        };
        types.iter().map(|ty| decoder.decode(ty, 0)).collect()
    }
}

pub struct Connection {
    stream: UnixStream,
    serial: u32,
    deadline: Instant,
}

fn system_bus_path() -> Result<BusAddress, String> {
    if let Ok(address) = std::env::var("DBUS_SYSTEM_BUS_ADDRESS") {
        for part in address.split(';') {
            if let Some(addr) = parse_address(part.trim()) {
                return Ok(addr);
            }
        }
        return Err(format!("unsupported DBUS_SYSTEM_BUS_ADDRESS {address:?}"));
    }
    Ok(BusAddress::Path("/run/dbus/system_bus_socket".into()))
}

enum BusAddress {
    Path(String),
    Abstract(String),
}

fn parse_address(address: &str) -> Option<BusAddress> {
    let params = address.strip_prefix("unix:")?;
    for param in params.split(',') {
        if let Some(path) = param.strip_prefix("path=") {
            return Some(BusAddress::Path(path.to_string()));
        }
        if let Some(name) = param.strip_prefix("abstract=") {
            return Some(BusAddress::Abstract(name.to_string()));
        }
    }
    None
}

fn connect_address(address: &BusAddress) -> Result<UnixStream, String> {
    match address {
        BusAddress::Path(path) => {
            UnixStream::connect(path).map_err(|e| format!("connect {path}: {e}"))
        }
        BusAddress::Abstract(name) => {
            use std::os::unix::io::FromRawFd;
            unsafe {
                let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                if fd < 0 {
                    return Err("socket failed".into());
                }
                let mut addr: libc::sockaddr_un = std::mem::zeroed();
                addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
                let bytes = name.as_bytes();
                if bytes.len() + 1 >= addr.sun_path.len() {
                    libc::close(fd);
                    return Err("abstract socket name too long".into());
                }
                // Leading NUL marks an abstract address.
                for (i, b) in bytes.iter().enumerate() {
                    addr.sun_path[i + 1] = *b as libc::c_char;
                }
                let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + bytes.len())
                    as libc::socklen_t;
                if libc::connect(fd, &addr as *const _ as *const libc::sockaddr, len) != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    return Err(format!("connect abstract {name}: {err}"));
                }
                Ok(UnixStream::from_raw_fd(fd))
            }
        }
    }
}

impl Connection {
    /// Connect to the system bus, authenticate, and say Hello, like
    /// godbus's system connection. `timeout` bounds the whole session:
    /// callers open a fresh connection per collection, as Go does.
    pub fn system(timeout: Duration) -> Result<Self, String> {
        let deadline = Instant::now() + timeout;
        let address = system_bus_path()?;
        let stream = connect_address(&address).or_else(|err| {
            // /var/run is usually a symlink to /run; try it when the
            // default path is missing, as is_available() checks both.
            if matches!(address, BusAddress::Path(ref p) if p == "/run/dbus/system_bus_socket") {
                connect_address(&BusAddress::Path(
                    "/var/run/dbus/system_bus_socket".into(),
                ))
            } else {
                Err(err)
            }
        })?;
        Self::from_stream(stream, deadline)
    }

    fn from_stream(mut stream: UnixStream, deadline: Instant) -> Result<Self, String> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("timed out connecting to system bus")?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;

        // AUTH EXTERNAL with the uid hex-encoded, then BEGIN.
        let uid = unsafe { libc::getuid() };
        let uid_hex: String = uid
            .to_string()
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut auth = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
        loop {
            stream
                .write_all(auth.as_bytes())
                .map_err(|e| format!("dbus auth: {e}"))?;
            let line = read_line(&mut stream)?;
            if line.starts_with("OK ") {
                stream
                    .write_all(b"BEGIN\r\n")
                    .map_err(|e| format!("dbus auth: {e}"))?;
                break;
            }
            if line.starts_with("REJECTED") && auth.contains("EXTERNAL") {
                auth = "AUTH ANONYMOUS 6265737a656c\r\n".to_string();
                continue;
            }
            return Err(format!("dbus auth rejected: {line}"));
        }

        let mut conn = Connection {
            stream,
            serial: 0,
            deadline,
        };
        conn.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        )?;
        Ok(conn)
    }

    fn check_deadline(&self) -> Result<(), String> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or("timed out talking to system bus")?;
        self.stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| e.to_string())
    }

    pub fn call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        args: &[Value],
    ) -> Result<Vec<Value>, String> {
        self.serial += 1;
        let serial = self.serial;
        let bytes = build_call(serial, destination, path, interface, member, signature, args)?;
        self.check_deadline()?;
        self.stream
            .write_all(&bytes)
            .map_err(|e| format!("dbus write: {e}"))?;
        loop {
            let message = self.read_message()?;
            if message.reply_serial != Some(serial) {
                continue; // signal or unrelated reply
            }
            return match message.msg_type {
                2 => message.values(),
                3 => {
                    let detail = message
                        .values()
                        .ok()
                        .and_then(|v| v.first().and_then(Value::as_str).map(str::to_string));
                    Err(match (message.error_name, detail) {
                        (Some(name), Some(detail)) => format!("{name}: {detail}"),
                        (Some(name), None) => name,
                        _ => "dbus error reply".into(),
                    })
                }
                other => Err(format!("unexpected dbus message type {other}")),
            };
        }
    }

    fn read_message(&mut self) -> Result<Message, String> {
        self.check_deadline()?;
        let mut fixed = [0u8; 16];
        self.stream
            .read_exact(&mut fixed)
            .map_err(|e| format!("dbus read: {e}"))?;
        if fixed[0] != b'l' {
            return Err("big-endian dbus message unsupported".into());
        }
        let msg_type = fixed[1];
        let body_len = u32::from_le_bytes(fixed[4..8].try_into().unwrap()) as usize;
        let fields_len = u32::from_le_bytes(fixed[12..16].try_into().unwrap()) as usize;
        if body_len > MAX_MESSAGE || fields_len > MAX_MESSAGE {
            return Err("dbus message too large".into());
        }
        let header_len = 16 + fields_len;
        let body_offset = header_len.div_ceil(8) * 8;
        let mut rest = vec![0u8; body_offset - 16 + body_len];
        self.stream
            .read_exact(&mut rest)
            .map_err(|e| format!("dbus read: {e}"))?;
        let mut whole = fixed.to_vec();
        whole.extend_from_slice(&rest);
        parse_message(msg_type, &whole, fields_len, body_offset)
    }
}

fn read_line(stream: &mut UnixStream) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if line.len() > 4096 {
            return Err("dbus auth line too long".into());
        }
        stream
            .read_exact(&mut byte)
            .map_err(|e| format!("dbus auth: {e}"))?;
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

fn build_call(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: &str,
    args: &[Value],
) -> Result<Vec<u8>, String> {
    let types = parse_signature(signature)?;
    if types.len() != args.len() {
        return Err("argument count does not match signature".into());
    }
    // Body first, encoded at an 8-aligned offset like on the wire.
    let mut body = vec![0u8; 8];
    for (ty, arg) in types.iter().zip(args) {
        encode(&mut body, ty, arg)?;
    }
    let body = body[8..].to_vec();

    // Header fields: a(yv) of PATH, INTERFACE, MEMBER, DESTINATION,
    // SIGNATURE. Field codes per the D-Bus specification.
    let fields: [(u8, &str, &str); 5] = [
        (1, "o", path),
        (2, "s", interface),
        (3, "s", member),
        (6, "s", destination),
        (8, "g", signature),
    ];
    let mut header = Vec::new();
    header.push(b'l');
    header.push(1); // method call
    header.push(0); // flags
    header.push(1); // protocol version
    header.extend_from_slice(&(body.len() as u32).to_le_bytes());
    header.extend_from_slice(&serial.to_le_bytes());
    let fields_len_pos = header.len();
    header.extend_from_slice(&[0; 4]);
    pad_to(&mut header, 8);
    let fields_start = header.len();
    for (code, sig, value) in fields {
        if code == 8 && signature.is_empty() {
            continue;
        }
        pad_to(&mut header, 8);
        header.push(code);
        // Variant: signature, padding to the contained alignment, value.
        encode(&mut header, &Type::Signature, &Value::Str(sig.into()))?;
        let ty = parse_signature(sig)?;
        encode(&mut header, &ty[0], &Value::Str(value.into()))?;
    }
    let fields_len = (header.len() - fields_start) as u32;
    header[fields_len_pos..fields_len_pos + 4].copy_from_slice(&fields_len.to_le_bytes());
    pad_to(&mut header, 8);
    header.extend_from_slice(&body);
    Ok(header)
}

fn parse_message(
    msg_type: u8,
    whole: &[u8],
    fields_len: usize,
    body_offset: usize,
) -> Result<Message, String> {
    let mut decoder = Decoder {
        data: whole,
        pos: 16,
    };
    let fields_end = 16 + fields_len;
    let mut reply_serial = None;
    let mut error_name = None;
    let mut signature = String::new();
    while decoder.pos < fields_end {
        decoder.align(8)?;
        if decoder.pos >= fields_end {
            break;
        }
        let code = decoder.take(1)?[0];
        let value = decoder.decode(&Type::Variant, 0)?;
        match code {
            4 => error_name = value.as_str().map(str::to_string),
            5 => reply_serial = value.as_u64().map(|n| n as u32),
            8 => signature = value.as_str().unwrap_or_default().to_string(),
            _ => {}
        }
    }
    Ok(Message {
        msg_type,
        reply_serial,
        error_name,
        signature,
        body: whole.get(body_offset..).unwrap_or_default().to_vec(),
        body_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(signature: &str, args: &[Value]) -> Vec<Value> {
        let bytes = build_call(
            7,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "ListUnitsByPatterns",
            signature,
            args,
        )
        .unwrap();
        let fields_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let body_offset = (16 + fields_len).div_ceil(8) * 8;
        let message = parse_message(1, &bytes, fields_len, body_offset).unwrap();
        assert_eq!(message.signature, signature);
        message.values().unwrap()
    }

    #[test]
    fn encodes_string_arrays() {
        let args = vec![
            Value::Array(vec![Value::Str("loaded".into())]),
            Value::Array(vec![Value::Str("*.service".into())]),
        ];
        assert_eq!(roundtrip("asas", &args), args);
    }

    #[test]
    fn decodes_unit_structs_and_variants() {
        // a(ssssssouso) as ListUnitsByPatterns returns, plus a{sv}.
        let units = Value::Array(vec![Value::Struct(vec![
            Value::Str("sshd.service".into()),
            Value::Str("OpenSSH".into()),
            Value::Str("loaded".into()),
            Value::Str("active".into()),
            Value::Str("running".into()),
            Value::Str("".into()),
            Value::Str("/org/freedesktop/systemd1/unit/sshd_2eservice".into()),
            Value::U64(0),
            Value::Str("".into()),
            Value::Str("/".into()),
        ])]);
        let props = Value::Dict(vec![
            (
                Value::Str("MemoryCurrent".into()),
                Value::Variant(Box::new(Value::U64(12345))),
            ),
            (
                Value::Str("Description".into()),
                Value::Variant(Box::new(Value::Str("yes".into()))),
            ),
            (
                Value::Str("ExecMainStatus".into()),
                Value::Variant(Box::new(Value::I64(-1))),
            ),
        ]);
        let decoded = roundtrip("a(ssssssouso)a{sv}", &[units.clone(), props.clone()]);
        assert_eq!(decoded, vec![units, props]);
        // Description=yes stays a string, not a bool.
        assert_eq!(decoded[1].to_json()["Description"], "yes");
    }

    #[test]
    fn truncated_and_bogus_messages_error_not_panic() {
        let bytes = build_call(1, "d", "/p", "i", "M", "s", &[Value::Str("x".into())]).unwrap();
        for cut in 0..bytes.len() {
            let fields_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            let body_offset = (16 + fields_len).div_ceil(8) * 8;
            if let Ok(message) = parse_message(2, &bytes[..cut], fields_len, body_offset) {
                let _ = message.values();
            }
        }
        assert!(parse_signature("a{sv").is_err());
        assert!(parse_signature("z").is_err());
        assert!(parse_signature("(((((((((((((((((((((((((((((((((s").is_err());
    }

    /// Smoke test against a real bus: DBUS_SYSTEM_BUS_ADDRESS set to a
    /// dbus-daemon session address, e.g.
    /// `dbus-daemon --session --print-address --fork`.
    #[test]
    #[ignore]
    fn live_bus_hello_and_list_names() {
        let mut conn = Connection::system(Duration::from_secs(5)).unwrap();
        let names = conn
            .call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "ListNames",
                "",
                &[],
            )
            .unwrap();
        assert!(matches!(&names[0], Value::Array(items) if !items.is_empty()));
        // Error replies surface as errors, not panics or hangs.
        let err = conn.call(
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &[
                Value::Str("org.freedesktop.systemd1.Manager".into()),
                Value::Str("Version".into()),
            ],
        );
        assert!(err.is_err(), "{err:?}");
    }
}
