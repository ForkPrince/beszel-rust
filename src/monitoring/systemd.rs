use crate::config::{get_env, round_two};
use crate::monitoring::run_command;
use crate::wire::SystemdService;
#[cfg(any(target_os = "linux", test))]
use serde_json::Map;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

pub fn is_available() -> bool {
    for p in [
        "/run/systemd/system",
        "/run/dbus/system_bus_socket",
        "/var/run/dbus/system_bus_socket",
    ] {
        if Path::new(p).exists() {
            return true;
        }
    }
    std::fs::read_to_string("/proc/1/comm")
        .map(|s| s.trim() == "systemd")
        .unwrap_or(false)
}

pub fn service_patterns() -> Vec<String> {
    let mut patterns = Vec::new();
    if let Some(raw) = get_env("SERVICE_PATTERNS") {
        if !raw.is_empty() {
            for p in raw.split(',') {
                let mut p = p.trim().to_string();
                if p.is_empty() {
                    continue;
                }
                if !p.ends_with("timer") && !p.ends_with(".service") {
                    p.push_str(".service");
                }
                patterns.push(p);
            }
        }
    }
    if patterns.is_empty() {
        patterns.push("*.service".to_string());
    }
    patterns
}

pub fn unit_name(name: &str) -> String {
    if name.ends_with(".service") || name.ends_with(".timer") {
        name.to_string()
    } else {
        format!("{name}.service")
    }
}

pub fn unescape_name(name: &str) -> String {
    if !name.contains("\\x") {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let Ok(v) = u8::from_str_radix(&name[i + 2..i + 4], 16) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Logical CPUs usable by this process, like Go's runtime.NumCPU.
/// available_parallelism is cgroup-quota aware, which would inflate
/// systemd CPU percentages inside a quota-limited container.
fn logical_cpus() -> u64 {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 {
            let count = libc::CPU_COUNT(&set);
            if count > 0 {
                return count as u64;
            }
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1)
}

#[derive(Clone, Debug)]
struct PrevService {
    cpu_nsec: u64,
    at: Option<Instant>,
}

pub struct SystemdManager {
    pub logs_enabled: bool,
    cache: HashMap<String, SystemdService>,
    prev: HashMap<String, PrevService>,
    pub fresh: bool,
}

impl SystemdManager {
    pub async fn new() -> Option<Self> {
        if cfg!(not(target_os = "linux")) {
            return None;
        }
        if get_env("SKIP_SYSTEMD")
            .map(|v| v == "true")
            .unwrap_or(false)
        {
            return None;
        }
        if !is_available() {
            return None;
        }
        // Confirm systemd is on the bus (dbus may exist without it,
        // e.g. runit/OpenRC), like Go's GetManagerProperty("Version").
        let probe = tokio::task::spawn_blocking(probe_systemd).await;
        if !matches!(probe, Ok(Ok(()))) {
            log::debug!("systemd not available on dbus: {probe:?}");
            return None;
        }
        let logs_enabled = if get_env("SKIP_SYSTEMD_LOGS")
            .map(|v| v == "true")
            .unwrap_or(false)
        {
            false
        } else {
            run_command(
                "journalctl",
                &["--system", "--quiet", "--no-pager", "--lines", "1"],
                Duration::from_millis(2100),
            )
            .await
            .map(|(_, _, ok)| ok)
            .unwrap_or(false)
        };
        let mut m = Self {
            logs_enabled,
            cache: HashMap::new(),
            prev: HashMap::new(),
            fresh: false,
        };
        m.collect().await;
        Some(m)
    }

    pub fn count(&self) -> u16 {
        self.cache.len() as u16
    }

    pub fn failed_count(&self) -> u16 {
        self.cache.values().filter(|s| s.state == 2).count() as u16
    }

    pub fn fresh(&self) -> bool {
        self.fresh
    }

    pub fn services_snapshot(&mut self) -> Vec<SystemdService> {
        self.fresh = false;
        self.cache.values().cloned().collect()
    }

    pub async fn collect(&mut self) -> Vec<SystemdService> {
        let patterns = service_patterns();
        let units = match tokio::task::spawn_blocking(move || collect_units(&patterns)).await {
            Ok(Ok(units)) => units,
            Ok(Err(err)) => {
                log::error!("error listing systemd service units: {err}");
                return Vec::new();
            }
            Err(err) => {
                log::error!("error listing systemd service units: {err}");
                return Vec::new();
            }
        };
        let now = Instant::now();
        let mut current = std::collections::HashSet::new();
        let mut services = Vec::new();
        for unit in units {
            current.insert(unit.name.clone());
            let update = match unit.action {
                UnitAction::Keep => continue,
                UnitAction::Remove => {
                    self.cache.remove(&unit.name);
                    self.prev.remove(&unit.name);
                    continue;
                }
                UnitAction::Update(update) => update,
            };
            // TrimSuffix once: foo.service.service -> foo.service.
            let short_name = unescape_name(
                unit.name.strip_suffix(".service").unwrap_or(&unit.name),
            );
            let entry = self
                .cache
                .entry(unit.name.clone())
                .or_insert_with(|| SystemdService {
                    name: short_name,
                    ..Default::default()
                });
            entry.state = parse_state(&unit.active);
            entry.sub = parse_sub_state(&unit.sub);
            if !unit.name.ends_with(".timer") {
                // Timers have no processes; Go leaves cpu/mem untouched.
                let mem_peak = update
                    .mem_peak
                    .unwrap_or(entry.mem_peak)
                    .max(update.mem);
                entry.mem = update.mem;
                entry.mem_peak = entry.mem_peak.max(mem_peak);
                let prev = self.prev.get(&unit.name).cloned();
                let mut cpu = entry.cpu;
                match prev {
                    None => cpu = 0.0,
                    Some(p) if update.cpu_ns < p.cpu_nsec => cpu = 0.0,
                    Some(p) => {
                        if let Some(at) = p.at {
                            let elapsed = now.duration_since(at).as_nanos() as u64;
                            if elapsed > 0 {
                                cpu = round_two(
                                    (update.cpu_ns - p.cpu_nsec) as f64
                                        / (elapsed * logical_cpus()) as f64
                                        * 100.0,
                                );
                            }
                        }
                    }
                }
                entry.cpu = cpu;
                entry.cpu_peak = entry.cpu_peak.max(cpu);
                self.prev.insert(
                    unit.name.clone(),
                    PrevService {
                        cpu_nsec: update.cpu_ns,
                        at: Some(now),
                    },
                );
            }
            services.push(entry.clone());
        }
        self.cache.retain(|k, _| current.contains(k));
        self.prev.retain(|k, _| current.contains(k));
        self.fresh = true;
        services
    }

    pub async fn details(&self, service_name: &str) -> Result<Value, String> {
        let unit = unit_name(service_name);
        tokio::task::spawn_blocking(move || service_details(&unit))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn logs(&self, service_name: &str) -> Result<String, String> {
        if !self.logs_enabled {
            return Err("systemd logs disabled".to_string());
        }
        // Only monitored units, matched by unit name or unescaped
        // service name; journalctl gets the real unit name.
        let unit = unit_name(service_name);
        let unit = if self.cache.contains_key(&unit) {
            unit
        } else if let Some((unit, _)) =
            self.cache.iter().find(|(_, s)| s.name == service_name)
        {
            unit.clone()
        } else {
            return Err(format!("service {service_name:?} is not monitored"));
        };
        let (out, err, ok) = run_command(
            "journalctl",
            &[
                "--quiet",
                "--no-pager",
                "--output=short-iso",
                "--unit",
                &unit,
                "--lines",
                "200",
            ],
            Duration::from_millis(2100),
        )
        .await
        .map_err(|e| e.to_string())?;
        if !ok {
            return Err(if err.trim().is_empty() {
                "journalctl failed".to_string()
            } else {
                err.trim().to_string()
            });
        }
        Ok(out.chars().take(4 * 1024 * 1024).collect())
    }
}

fn parse_state(active: &str) -> u8 {
    match active {
        "active" => 0,
        "inactive" => 1,
        "failed" => 2,
        "activating" => 3,
        "deactivating" => 4,
        "reloading" => 5,
        _ => 1,
    }
}

fn parse_sub_state(sub: &str) -> u8 {
    match sub {
        "dead" => 0,
        "running" => 1,
        "exited" => 2,
        "failed" => 3,
        "waiting" => 5,
        "elapsed" => 6,
        _ => 4,
    }
}

struct RawUpdate {
    mem: u64,
    mem_peak: Option<u64>,
    cpu_ns: u64,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum UnitAction {
    Update(RawUpdate),
    /// Listed but never active (or property read failed): retain any
    /// prior entry untouched, e.g. an activating unit, so its state
    /// and the failed count don't drop mid-run.
    Keep,
    /// Never active and inactive again: drop any prior entry.
    Remove,
}

struct RawUnit {
    name: String,
    active: String,
    sub: String,
    action: UnitAction,
}

#[cfg(target_os = "linux")]
mod dbus_impl {
    use super::*;
    use crate::monitoring::dbus::{Connection, Value as DbusValue};

    const DEST: &str = "org.freedesktop.systemd1";
    const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
    const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
    const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
    const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
    const TIMER_IFACE: &str = "org.freedesktop.systemd1.Timer";
    const PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

    fn get_property(
        conn: &mut Connection,
        path: &str,
        iface: &str,
        name: &str,
    ) -> Result<DbusValue, String> {
        let values = conn.call(
            DEST,
            path,
            PROPS_IFACE,
            "Get",
            "ss",
            &[DbusValue::Str(iface.into()), DbusValue::Str(name.into())],
        )?;
        values
            .into_iter()
            .next()
            .map(|v| v.unwrap_variant().clone())
            .ok_or_else(|| format!("empty reply reading {name}"))
    }

    fn get_all(
        conn: &mut Connection,
        path: &str,
        iface: &str,
    ) -> Result<Vec<(String, DbusValue)>, String> {
        let values = conn.call(
            DEST,
            path,
            PROPS_IFACE,
            "GetAll",
            "s",
            &[DbusValue::Str(iface.into())],
        )?;
        match values.into_iter().next() {
            Some(DbusValue::Dict(pairs)) => Ok(pairs
                .into_iter()
                .filter_map(|(k, v)| {
                    k.as_str()
                        .map(|k| (k.to_string(), v.unwrap_variant().clone()))
                })
                .collect()),
            _ => Err(format!("unexpected GetAll reply for {iface}")),
        }
    }

    fn unit_path(conn: &mut Connection, unit: &str) -> Result<String, String> {
        let values = conn.call(
            DEST,
            MANAGER_PATH,
            MANAGER_IFACE,
            "GetUnit",
            "s",
            &[DbusValue::Str(unit.into())],
        )?;
        values
            .first()
            .and_then(DbusValue::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("no object path for {unit}"))
    }

    pub fn probe() -> Result<(), String> {
        let mut conn = Connection::system(Duration::from_secs(5))?;
        get_property(&mut conn, MANAGER_PATH, MANAGER_IFACE, "Version")?;
        Ok(())
    }

    pub fn collect(patterns: &[String]) -> Result<Vec<RawUnit>, String> {
        let mut conn = Connection::system(Duration::from_secs(30))?;
        let values = conn.call(
            DEST,
            MANAGER_PATH,
            MANAGER_IFACE,
            "ListUnitsByPatterns",
            "asas",
            &[
                DbusValue::Array(vec![DbusValue::Str("loaded".into())]),
                DbusValue::Array(
                    patterns
                        .iter()
                        .map(|p| DbusValue::Str(p.clone()))
                        .collect(),
                ),
            ],
        )?;
        let units = match values.into_iter().next() {
            Some(DbusValue::Array(units)) => units,
            _ => return Err("unexpected ListUnitsByPatterns reply".into()),
        };
        let mut result = Vec::with_capacity(units.len());
        for unit in units {
            let DbusValue::Struct(fields) = unit else {
                continue;
            };
            let field = |i: usize| fields.get(i).and_then(DbusValue::as_str).unwrap_or("");
            let (name, active, sub, path) = (field(0), field(3), field(4), field(6));
            if name.is_empty() || path.is_empty() {
                continue;
            }
            let action = unit_action(&mut conn, name, active, path);
            result.push(RawUnit {
                name: name.to_string(),
                active: active.to_string(),
                sub: sub.to_string(),
                action,
            });
        }
        Ok(result)
    }

    fn unit_action(
        conn: &mut Connection,
        name: &str,
        active: &str,
        path: &str,
    ) -> UnitAction {
        // Failed units are kept without an active time: a oneshot that
        // fails while starting never becomes active.
        if active != "failed" {
            match get_property(conn, path, UNIT_IFACE, "ActiveEnterTimestamp") {
                Ok(value) => {
                    let ts = value.as_u64().unwrap_or(0);
                    if ts == 0 || ts == u64::MAX {
                        return if active == "inactive" {
                            UnitAction::Remove
                        } else {
                            UnitAction::Keep
                        };
                    }
                }
                Err(_) => return UnitAction::Keep,
            }
        }
        if name.ends_with(".timer") {
            return UnitAction::Update(RawUpdate {
                mem: 0,
                mem_peak: None,
                cpu_ns: 0,
            });
        }
        let read_u64 = |conn: &mut Connection, prop: &str| -> Option<u64> {
            get_property(conn, path, SERVICE_IFACE, prop)
                .ok()
                .and_then(|v| v.as_u64())
                .filter(|v| *v != u64::MAX)
        };
        UnitAction::Update(RawUpdate {
            mem: read_u64(conn, "MemoryCurrent").unwrap_or(0),
            mem_peak: read_u64(conn, "MemoryPeak"),
            // CPUUsageNSec keeps MaxUint64 as-is, like Go.
            cpu_ns: get_property(conn, path, SERVICE_IFACE, "CPUUsageNSec")
                .ok()
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        })
    }

    pub fn details(unit: &str) -> Result<Value, String> {
        let mut conn = Connection::system(Duration::from_secs(10))?;
        let path = unit_path(&mut conn, unit)?;
        // All Unit properties with native types, like Go.
        let mut map = Map::new();
        for (key, value) in get_all(&mut conn, &path, UNIT_IFACE)? {
            map.insert(key, value.to_json());
        }
        if unit.ends_with(".timer") {
            let timer_props: HashMap<String, DbusValue> =
                get_all(&mut conn, &path, TIMER_IFACE)?.into_iter().collect();
            add_timer_details(
                &mut map,
                &timer_props,
                unix_now_usec(),
                monotonic_now_usec(),
            );
            // The timer's own result doesn't say whether the service
            // it starts succeeded.
            if let Some(job) = timer_props
                .get("Unit")
                .and_then(DbusValue::as_str)
                .filter(|job| job.ends_with(".service"))
                .map(str::to_string)
            {
                if let Ok(job_path) = unit_path(&mut conn, &job) {
                    if let Ok(job_props) = get_all(&mut conn, &job_path, UNIT_IFACE) {
                        let mut job_props: HashMap<String, DbusValue> =
                            job_props.into_iter().collect();
                        for prop in ["Result", "ExecMainStatus"] {
                            if let Ok(value) =
                                get_property(&mut conn, &job_path, SERVICE_IFACE, prop)
                            {
                                job_props.insert(prop.into(), value);
                            }
                        }
                        add_timer_job_details(&mut map, &job_props);
                    }
                }
            }
            return Ok(Value::Object(map));
        }
        let service_props: HashMap<String, DbusValue> = get_all(&mut conn, &path, SERVICE_IFACE)
            .unwrap_or_default()
            .into_iter()
            .collect();
        for prop in [
            "MainPID",
            "ExecMainPID",
            "TasksCurrent",
            "TasksMax",
            "MemoryCurrent",
            "MemoryPeak",
            "MemoryLimit",
            "CPUUsageNSec",
            "NRestarts",
            "ExecMainStartTimestampRealtime",
            "Result",
        ] {
            if let Some(value) = service_props.get(prop) {
                // MaxUint64 means unlimited; null for the frontend.
                if value.as_u64() == Some(u64::MAX) {
                    map.insert(prop.into(), Value::Null);
                } else {
                    map.insert(prop.into(), value.to_json());
                }
            }
        }
        Ok(Value::Object(map))
    }
}

fn probe_systemd() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return dbus_impl::probe();
    #[cfg(not(target_os = "linux"))]
    Err("systemd is Linux-only".into())
}

fn collect_units(patterns: &[String]) -> Result<Vec<RawUnit>, String> {
    #[cfg(target_os = "linux")]
    return dbus_impl::collect(patterns);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = patterns;
        Err("systemd is Linux-only".into())
    }
}

fn service_details(unit: &str) -> Result<Value, String> {
    #[cfg(target_os = "linux")]
    return dbus_impl::details(unit);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = unit;
        Err("systemd is Linux-only".into())
    }
}

#[cfg(target_os = "linux")]
fn unix_now_usec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn monotonic_now_usec() -> i64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    ts.tv_sec as i64 * 1_000_000 + ts.tv_nsec as i64 / 1_000
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn format_timer_span(usec: u64) -> String {
    // Go: time.Duration string with trailing zero units trimmed.
    let total_ms = usec / 1_000;
    if usec < 1_000_000 {
        if usec == 0 {
            return "0s".into();
        }
        if usec % 1_000 == 0 {
            return format!("{total_ms}ms");
        }
        return format!("{usec}µs");
    }
    let secs = usec as f64 / 1_000_000.0;
    let hours = (secs / 3600.0).floor() as u64;
    let minutes = ((secs - hours as f64 * 3600.0) / 60.0).floor() as u64;
    let rem = secs - hours as f64 * 3600.0 - minutes as f64 * 60.0;
    let rem_str = if rem.fract() == 0.0 {
        format!("{}", rem as u64)
    } else {
        format!("{rem:.6}")
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string()
    };
    let mut span = String::new();
    if hours > 0 {
        span.push_str(&format!("{hours}h"));
    }
    if hours > 0 || minutes > 0 {
        span.push_str(&format!("{minutes}m"));
    }
    span.push_str(&format!("{rem_str}s"));
    if let Some(stripped) = span.strip_suffix("m0s") {
        span = format!("{stripped}m");
    }
    if let Some(stripped) = span.strip_suffix("h0m") {
        span = format!("{stripped}h");
    }
    span
}

#[cfg(target_os = "linux")]
fn timer_usec(value: Option<&crate::monitoring::dbus::Value>) -> Option<i64> {
    let usec = value?.as_u64()?;
    if usec == 0 || usec > i64::MAX as u64 {
        return None;
    }
    Some(usec as i64)
}

#[cfg(target_os = "linux")]
fn timer_schedule(props: &HashMap<String, crate::monitoring::dbus::Value>) -> Vec<String> {
    use crate::monitoring::dbus::Value as DbusValue;
    let mut schedule = Vec::new();
    if let Some(DbusValue::Array(triggers)) = props.get("TimersCalendar") {
        for trigger in triggers {
            if let DbusValue::Struct(fields) = trigger {
                if fields.len() > 1 {
                    schedule.push(format!(
                        "{}={}",
                        fields[0].as_str().unwrap_or_default(),
                        fields[1].as_str().unwrap_or_default()
                    ));
                }
            }
        }
    }
    if let Some(DbusValue::Array(triggers)) = props.get("TimersMonotonic") {
        for trigger in triggers {
            let DbusValue::Struct(fields) = trigger else {
                continue;
            };
            if fields.len() < 2 {
                continue;
            }
            let Some(setting) = fields[0].as_str() else {
                continue;
            };
            let Some(usec) = fields[1].as_u64().filter(|u| *u <= (i64::MAX / 1000) as u64)
            else {
                continue;
            };
            let setting = format!("{}Sec", setting.strip_suffix("USec").unwrap_or(setting));
            schedule.push(format!("{setting}={}", format_timer_span(usec)));
        }
    }
    schedule
}

#[cfg(target_os = "linux")]
fn add_timer_details(
    map: &mut Map<String, Value>,
    props: &HashMap<String, crate::monitoring::dbus::Value>,
    now_usec: i64,
    monotonic_now: i64,
) {
    map.insert(
        "Result".into(),
        props
            .get("Result")
            .map(|v| v.to_json())
            .unwrap_or(Value::Null),
    );
    map.insert(
        "TimerSchedule".into(),
        Value::Array(
            timer_schedule(props)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    if let Some(last) = timer_usec(props.get("LastTriggerUSec")) {
        map.insert("LastTriggerUSec".into(), Value::Number(last.into()));
    }
    let mut next = timer_usec(props.get("NextElapseUSecRealtime"));
    if let Some(monotonic) = timer_usec(props.get("NextElapseUSecMonotonic")) {
        let realtime = now_usec + monotonic - monotonic_now;
        if next.map(|n| realtime < n).unwrap_or(true) {
            next = Some(realtime);
        }
    }
    if let Some(next) = next {
        map.insert("NextElapseUSec".into(), Value::Number(next.into()));
    }
}

#[cfg(target_os = "linux")]
fn add_timer_job_details(
    map: &mut Map<String, Value>,
    props: &HashMap<String, crate::monitoring::dbus::Value>,
) {
    let Some(start) = timer_usec(props.get("InactiveExitTimestampMonotonic")) else {
        return;
    };
    let mut end = timer_usec(props.get("InactiveEnterTimestampMonotonic")).unwrap_or(0);
    if props.get("SubState").and_then(|v| v.as_str()) == Some("exited") {
        end = timer_usec(props.get("ActiveEnterTimestampMonotonic")).unwrap_or(0);
    }
    if end < start {
        map.insert("JobResult".into(), Value::String("running".into()));
        return;
    }
    map.insert(
        "JobResult".into(),
        props
            .get("Result")
            .map(|v| v.to_json())
            .unwrap_or(Value::Null),
    );
    map.insert(
        "JobDurationUSec".into(),
        Value::Number((end - start).into()),
    );
    if let Some(status) = props.get("ExecMainStatus") {
        map.insert("JobExitStatus".into(), status.to_json());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_sub_states() {
        assert_eq!(parse_sub_state("waiting"), 5);
        assert_eq!(parse_sub_state("elapsed"), 6);
        assert_eq!(parse_sub_state("running"), 1);
        assert_eq!(parse_sub_state("other"), 4);
    }

    #[test]
    fn name_strips_one_service_suffix() {
        let strip = |n: &str| n.strip_suffix(".service").unwrap_or(n).to_string();
        assert_eq!(strip("foo.service.service"), "foo.service");
        assert_eq!(strip("foo.service"), "foo");
        assert_eq!(strip("foo.timer"), "foo.timer");
    }

    #[test]
    fn timer_span_formatting() {
        assert_eq!(format_timer_span(900_000_000), "15m");
        assert_eq!(format_timer_span(3_600_000_000), "1h");
        assert_eq!(format_timer_span(90_000_000), "1m30s");
        assert_eq!(format_timer_span(30_000_000), "30s");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn timer_details_from_dbus_props() {
        use crate::monitoring::dbus::Value as DbusValue;
        let props: HashMap<String, DbusValue> = [
            ("Result".into(), DbusValue::Str("success".into())),
            (
                "TimersCalendar".into(),
                DbusValue::Array(vec![DbusValue::Struct(vec![
                    DbusValue::Str("OnCalendar".into()),
                    DbusValue::Str("*-*-* 06:00:00".into()),
                    DbusValue::U64(0),
                ])]),
            ),
            (
                "TimersMonotonic".into(),
                DbusValue::Array(vec![DbusValue::Struct(vec![
                    DbusValue::Str("OnBootUSec".into()),
                    DbusValue::U64(900_000_000),
                    DbusValue::U64(0),
                ])]),
            ),
            ("LastTriggerUSec".into(), DbusValue::U64(123_000_000)),
            (
                "NextElapseUSecRealtime".into(),
                DbusValue::U64(1_500_000_000),
            ),
            (
                "NextElapseUSecMonotonic".into(),
                DbusValue::U64(600_000_000),
            ),
        ]
        .into_iter()
        .collect();
        let mut map = Map::new();
        add_timer_details(&mut map, &props, 1_000_000_000, 400_000_000);
        assert_eq!(map["Result"], Value::String("success".into()));
        assert_eq!(
            map["TimerSchedule"],
            Value::Array(vec![
                Value::String("OnCalendar=*-*-* 06:00:00".into()),
                Value::String("OnBootSec=15m".into()),
            ])
        );
        assert_eq!(map["LastTriggerUSec"].as_i64().unwrap(), 123_000_000);
        assert_eq!(map["NextElapseUSec"].as_i64().unwrap(), 1_200_000_000);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn timer_job_details() {
        use crate::monitoring::dbus::Value as DbusValue;
        let props: HashMap<String, DbusValue> = [
            ("SubState".into(), DbusValue::Str("dead".into())),
            ("Result".into(), DbusValue::Str("success".into())),
            ("ExecMainStatus".into(), DbusValue::I64(0)),
            (
                "InactiveExitTimestampMonotonic".into(),
                DbusValue::U64(1_000_000),
            ),
            (
                "InactiveEnterTimestampMonotonic".into(),
                DbusValue::U64(3_500_000),
            ),
            (
                "ActiveEnterTimestampMonotonic".into(),
                DbusValue::U64(0),
            ),
        ]
        .into_iter()
        .collect();
        let mut map = Map::new();
        add_timer_job_details(&mut map, &props);
        assert_eq!(map["JobResult"], Value::String("success".into()));
        assert_eq!(map["JobDurationUSec"].as_i64().unwrap(), 2_500_000);
        assert_eq!(map["JobExitStatus"].as_i64().unwrap(), 0);

        let mut running = Map::new();
        let mut props = props.clone();
        props.insert(
            "InactiveEnterTimestampMonotonic".into(),
            DbusValue::U64(0),
        );
        add_timer_job_details(&mut running, &props);
        assert_eq!(running["JobResult"], Value::String("running".into()));
        assert!(!running.contains_key("JobDurationUSec"));
    }
}
