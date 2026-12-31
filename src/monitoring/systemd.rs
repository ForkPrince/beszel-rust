use crate::config::{get_env, round_two};
use crate::monitoring::run_command;
use crate::wire::SystemdService;
use serde_json::{Map, Value};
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
        // Confirm systemd is actually responding.
        if run_command(
            "systemctl",
            &["show", "--property=Version", "--value"],
            Duration::from_secs(2),
        )
        .await
        .map(|(out, _, ok)| !ok || out.trim().is_empty())
        .unwrap_or(true)
        {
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
        let args = vec![
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--type=service,timer",
        ];
        let Ok((out, _, ok)) = run_command("systemctl", &args, Duration::from_secs(4)).await else {
            return Vec::new();
        };
        if !ok {
            return Vec::new();
        }
        let mut current = std::collections::HashSet::new();
        let mut names = Vec::new();
        for line in out.lines() {
            let mut fields = line.split_whitespace();
            let Some(unit) = fields.next() else { continue };
            if !unit.contains('.') {
                continue;
            }
            if !patterns
                .iter()
                .any(|p| crate::monitoring::wildcard_match(p, unit))
            {
                continue;
            }
            let load = fields.next().unwrap_or("");
            if load != "loaded" {
                continue;
            }
            let active = fields.next().unwrap_or("");
            let sub = fields.next().unwrap_or("");
            names.push((unit.to_string(), active.to_string(), sub.to_string()));
        }
        if names.is_empty() {
            // Also include loaded inactive services, which list-units --all shows,
            // but fall back to list-unit-files when needed.
            return Vec::new();
        }
        let unit_list: Vec<String> = names.iter().map(|(u, _, _)| u.clone()).collect();
        // --timestamp=unix renders ActiveEnterTimestamp as @<seconds>;
        // without it the human-readable date never parses and every
        // unit looks like it has never been active.
        let mut cmd_args: Vec<&str> = vec![
            "show",
            "--no-pager",
            "--timestamp=unix",
            "--property=Id,ActiveState,SubState,ActiveEnterTimestamp,MemoryCurrent,MemoryPeak,CPUUsageNSec",
        ];
        for u in &unit_list {
            cmd_args.push(u);
        }
        let props = run_command("systemctl", &cmd_args, Duration::from_secs(5))
            .await
            .map(|(o, _, _)| parse_show_blocks(&o))
            .unwrap_or_default();
        let now = Instant::now();
        let mut services = Vec::new();
        for (unit, fallback_active, fallback_sub) in names {
            let block = props.get(&unit).cloned().unwrap_or_default();
            let active = block.get("ActiveState").cloned().unwrap_or(fallback_active);
            let sub = block.get("SubState").cloned().unwrap_or(fallback_sub);
            // Skip units that have never been active unless failed.
            if active != "failed" {
                let entered = block
                    .get("ActiveEnterTimestamp")
                    .map(|v| v.trim())
                    .unwrap_or("");
                let has_active = entered
                    .trim_start_matches('@')
                    .parse::<u64>()
                    .map(|v| v != 0 && v != u64::MAX)
                    .unwrap_or(false);
                if !has_active {
                    if active == "inactive" {
                        self.cache.remove(&unit);
                        self.prev.remove(&unit);
                    }
                    continue;
                }
            }
            let state = match active.as_str() {
                "active" => 0,
                "inactive" => 1,
                "failed" => 2,
                "activating" => 3,
                "deactivating" => 4,
                "reloading" => 5,
                _ => 1,
            };
            let sub_state = parse_sub_state(&sub);
            let is_timer = unit.ends_with(".timer");
            let parse_mem = |key: &str| -> u64 {
                block
                    .get(key)
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v != u64::MAX)
                    .unwrap_or(0)
            };
            let mem = if is_timer {
                0
            } else {
                parse_mem("MemoryCurrent")
            };
            let mem_peak_raw = if is_timer { 0 } else { parse_mem("MemoryPeak") };
            let mem_peak = mem_peak_raw.max(mem);
            let cpu_ns = if is_timer {
                0
            } else {
                parse_mem("CPUUsageNSec")
            };
            let prev = self.prev.get(&unit).cloned();
            let mut cpu = 0.0;
            if let Some(p) = &prev {
                if let Some(at) = p.at {
                    let elapsed = now.duration_since(at).as_nanos() as u64;
                    if elapsed > 0 && cpu_ns >= p.cpu_nsec {
                        let cores = std::thread::available_parallelism()
                            .map(|n| n.get() as u64)
                            .unwrap_or(1);
                        cpu = round_two(
                            (cpu_ns - p.cpu_nsec) as f64 / (elapsed * cores) as f64 * 100.0,
                        );
                    }
                }
            }
            self.prev.insert(
                unit.clone(),
                PrevService {
                    cpu_nsec: cpu_ns,
                    at: Some(now),
                },
            );
            let short_name = unescape_name(unit.trim_end_matches(".service"));
            let entry = self
                .cache
                .entry(unit.clone())
                .or_insert_with(|| SystemdService {
                    name: short_name,
                    ..Default::default()
                });
            entry.state = state;
            entry.sub = sub_state;
            entry.cpu = cpu;
            entry.mem = mem;
            entry.mem_peak = entry.mem_peak.max(mem_peak);
            entry.cpu_peak = entry.cpu_peak.max(cpu);
            current.insert(unit.clone());
            services.push(entry.clone());
        }
        self.cache.retain(|k, _| current.contains(k));
        self.prev.retain(|k, _| current.contains(k));
        self.fresh = true;
        services
    }

    pub async fn details(&self, service_name: &str) -> Result<Value, String> {
        let unit = unit_name(service_name);
        let is_timer = unit.ends_with(".timer");
        let mut property_arg = "--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,UnitFilePreset,FragmentPath,Documentation,Wants,Requires,RequiredBy,After,Before,Conflicts,ActiveEnterTimestamp,ActiveExitTimestamp,InactiveEnterTimestamp,InactiveExitTimestamp,MainPID,ExecMainPID,TasksCurrent,TasksMax,MemoryCurrent,MemoryPeak,MemoryLimit,CPUUsageNSec,NRestarts,ExecMainStartTimestamp,Result".to_string();
        if is_timer {
            property_arg.push_str(",Unit,TimersCalendar,TimersMonotonic,LastTriggerUSec,LastTriggerUSecMonotonic,NextElapseUSecRealtime,NextElapseUSecMonotonic");
        }
        let output = run_command(
            "systemctl",
            &[
                "show",
                &unit,
                "--no-pager",
                "--timestamp=unix",
                &property_arg,
            ],
            Duration::from_millis(3000),
        )
        .await
        .map_err(|e| e.to_string())?;
        if !output.2 && output.0.trim().is_empty() {
            return Err(output.1.trim().to_string());
        }
        let mut props: HashMap<String, Vec<String>> = HashMap::new();
        for line in output.0.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            props
                .entry(k.to_string())
                .or_default()
                .push(v.trim().to_string());
        }
        let mut map = Map::new();
        for (k, values) in &props {
            if is_timer && TIMER_RAW_KEYS.contains(&k.as_str()) {
                continue;
            }
            let key = if k == "ExecMainStartTimestamp" {
                "ExecMainStartTimestampRealtime"
            } else {
                k.as_str()
            };
            map.insert(key.to_string(), detail_value(k, &values[0]));
        }
        if is_timer {
            add_timer_details(&mut map, &props, unix_now_usec(), monotonic_now_usec());
            if let Some(job) = props
                .get("Unit")
                .and_then(|v| v.first())
                .filter(|job| job.ends_with(".service"))
            {
                if let Ok(job_output) = run_command(
                    "systemctl",
                    &[
                        "show",
                        job,
                        "--no-pager",
                        "--timestamp=unix",
                        "--property=SubState,Result,ExecMainStatus,InactiveExitTimestampMonotonic,InactiveEnterTimestampMonotonic,ActiveEnterTimestampMonotonic",
                    ],
                    Duration::from_millis(3000),
                )
                .await
                {
                    if job_output.2 || !job_output.0.trim().is_empty() {
                        let job_props: HashMap<String, String> = job_output
                            .0
                            .lines()
                            .filter_map(|line| line.split_once('='))
                            .map(|(k, v)| (k.to_string(), v.trim().to_string()))
                            .collect();
                        add_timer_job_details(&mut map, &job_props);
                    }
                }
            }
        }
        Ok(Value::Object(map))
    }

    pub async fn logs(&self, service_name: &str) -> Result<String, String> {
        if !self.logs_enabled {
            return Err("systemd logs disabled".to_string());
        }
        let unit = unit_name(service_name);
        if !self.cache.contains_key(&unit) && !self.cache.values().any(|s| s.name == service_name) {
            return Err(format!("service {service_name:?} is not monitored"));
        }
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

const TIMER_RAW_KEYS: [&str; 8] = [
    "Unit",
    "TimersCalendar",
    "TimersMonotonic",
    "LastTriggerUSec",
    "LastTriggerUSecMonotonic",
    "NextElapseUSecRealtime",
    "NextElapseUSecMonotonic",
    "Result",
];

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

fn detail_value(k: &str, v: &str) -> Value {
    const ARRAY_KEYS: [&str; 7] = [
        "Documentation",
        "Wants",
        "Requires",
        "RequiredBy",
        "After",
        "Before",
        "Conflicts",
    ];
    if v.is_empty() && k.contains("Timestamp") {
        Value::Number(0.into())
    } else if v == "[not set]" || v == "infinity" {
        Value::Null
    } else if let Some(secs) = v.strip_prefix('@') {
        secs.parse::<u64>()
            .map(|s| Value::Number((s * 1_000_000).into()))
            .unwrap_or_else(|_| Value::String(v.to_string()))
    } else if ARRAY_KEYS.contains(&k) {
        Value::Array(
            v.split_whitespace()
                .map(|item| Value::String(item.to_string()))
                .collect(),
        )
    } else if let Ok(n) = v.parse::<u64>() {
        if n == u64::MAX {
            Value::Null
        } else {
            Value::Number(n.into())
        }
    } else if v == "yes" {
        Value::Bool(true)
    } else if v == "no" {
        Value::Bool(false)
    } else {
        Value::String(v.to_string())
    }
}

fn unix_now_usec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

fn monotonic_now_usec() -> i64 {
    #[cfg(windows)]
    {
        return unix_now_usec();
    }
    #[cfg(not(windows))]
    {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    ts.tv_sec as i64 * 1_000_000 + ts.tv_nsec as i64 / 1_000
    }
}

fn parse_systemd_span(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || value == "infinity" {
        return None;
    }
    if let Ok(usec) = value.parse::<u64>() {
        return Some(usec);
    }
    let mut total: u128 = 0;
    for token in value.split_whitespace() {
        let split = token
            .find(|c: char| c.is_ascii_alphabetic() || c == 'µ')
            .unwrap_or(token.len());
        let (number, unit) = token.split_at(split);
        let amount: f64 = number.parse().ok()?;
        if amount < 0.0 {
            return None;
        }
        let factor: u128 = match unit {
            "us" | "µs" | "μs" => 1,
            "ms" => 1_000,
            "s" | "sec" | "second" | "seconds" => 1_000_000,
            "min" | "minute" | "minutes" => 60_000_000,
            "h" | "hr" | "hour" | "hours" => 3_600_000_000,
            "d" | "day" | "days" => 86_400_000_000,
            "w" | "week" | "weeks" => 604_800_000_000,
            "M" | "month" | "months" => 2_629_746_000_000,
            "y" | "year" | "years" => 31_556_952_000_000,
            _ => return None,
        };
        total += (amount * factor as f64).round() as u128;
    }
    u64::try_from(total).ok()
}

fn format_timer_span(usec: u64) -> String {
    if usec == 0 {
        return "0s".to_string();
    }
    if usec < 1_000_000 {
        if usec % 1_000 == 0 {
            return format!("{}ms", usec / 1_000);
        }
        return format!("{usec}µs");
    }
    let total_secs = usec as f64 / 1_000_000.0;
    let hours = (total_secs / 3600.0).floor() as u64;
    let minutes = ((total_secs - hours as f64 * 3600.0) / 60.0).floor() as u64;
    let secs = total_secs - hours as f64 * 3600.0 - minutes as f64 * 60.0;
    let secs_str = if secs.fract() == 0.0 {
        format!("{}", secs as u64)
    } else {
        format!("{secs:.6}")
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
    span.push_str(&format!("{secs_str}s"));
    if let Some(stripped) = span.strip_suffix("m0s") {
        span = format!("{stripped}m");
    }
    if let Some(stripped) = span.strip_suffix("h0m") {
        span = format!("{stripped}h");
    }
    span
}

fn timer_trigger(value: &str) -> Option<(&str, &str)> {
    let inner = value.trim().strip_prefix('{')?.strip_suffix('}')?;
    let setting = inner.split(';').next()?.trim();
    setting.split_once('=')
}

fn timer_schedule(props: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut schedule = Vec::new();
    if let Some(calendar) = props.get("TimersCalendar") {
        for trigger in calendar {
            if let Some((setting, value)) = timer_trigger(trigger) {
                schedule.push(format!("{setting}={value}"));
            }
        }
    }
    if let Some(monotonic) = props.get("TimersMonotonic") {
        for trigger in monotonic {
            let Some((setting, value)) = timer_trigger(trigger) else {
                continue;
            };
            let Some(usec) = parse_systemd_span(value) else {
                continue;
            };
            if usec > (i64::MAX / 1000) as u64 {
                continue;
            }
            let setting = format!("{}Sec", setting.strip_suffix("USec").unwrap_or(setting));
            schedule.push(format!("{setting}={}", format_timer_span(usec)));
        }
    }
    schedule
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_systemd_date(value: &str) -> Option<i64> {
    let fields: Vec<&str> = value.split_whitespace().collect();
    let date_idx = fields
        .iter()
        .position(|f| f.contains('-') && f.len() == 10)?;
    let mut date = fields[date_idx].split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: i64 = date.next()?.parse().ok()?;
    let day: i64 = date.next()?.parse().ok()?;
    let time = fields.get(date_idx + 1)?;
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    let tz = fields.get(date_idx + 2).copied().unwrap_or("UTC");
    let naive_secs =
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    if tz == "UTC" || tz == "GMT" {
        return Some(naive_secs * 1_000_000);
    }
    #[cfg(windows)]
    {
        return Some(naive_secs * 1_000_000);
    }
    #[cfg(not(windows))]
    {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = (year - 1900) as i32;
    tm.tm_mon = (month - 1) as i32;
    tm.tm_mday = day as i32;
    tm.tm_hour = hour as i32;
    tm.tm_min = minute as i32;
    tm.tm_sec = second as i32;
    tm.tm_isdst = -1;
    let secs = unsafe { libc::mktime(&mut tm) };
    if secs < 0 {
        return None;
    }
    Some(secs as i64 * 1_000_000)
    }
}

fn timer_usec(value: Option<&String>) -> Option<i64> {
    let usec: u64 = value?.trim().parse().ok()?;
    if usec == 0 || usec > i64::MAX as u64 {
        return None;
    }
    Some(usec as i64)
}

fn add_timer_details(
    map: &mut Map<String, Value>,
    props: &HashMap<String, Vec<String>>,
    now_usec: i64,
    monotonic_now: i64,
) {
    let result = props
        .get("Result")
        .and_then(|v| v.first())
        .map(|v| Value::String(v.clone()))
        .unwrap_or(Value::Null);
    map.insert("Result".to_string(), result);
    map.insert(
        "TimerSchedule".to_string(),
        Value::Array(
            timer_schedule(props)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    let last_realtime = props
        .get("LastTriggerUSec")
        .and_then(|v| v.first())
        .and_then(|v| parse_systemd_date(v));
    let last_monotonic = props
        .get("LastTriggerUSecMonotonic")
        .and_then(|v| v.first())
        .and_then(|v| parse_systemd_span(v))
        .filter(|usec| *usec > 0)
        .map(|usec| now_usec + usec as i64 - monotonic_now);
    if let Some(last) = last_realtime.or(last_monotonic) {
        map.insert("LastTriggerUSec".to_string(), Value::Number(last.into()));
    }
    let mut next = props
        .get("NextElapseUSecRealtime")
        .and_then(|v| v.first())
        .and_then(|v| parse_systemd_date(v));
    if let Some(monotonic) = props
        .get("NextElapseUSecMonotonic")
        .and_then(|v| v.first())
        .and_then(|v| parse_systemd_span(v))
        .filter(|usec| *usec > 0)
    {
        let realtime = now_usec + monotonic as i64 - monotonic_now;
        if next.map(|n| realtime < n).unwrap_or(true) {
            next = Some(realtime);
        }
    }
    if let Some(next) = next {
        map.insert("NextElapseUSec".to_string(), Value::Number(next.into()));
    }
}

fn add_timer_job_details(map: &mut Map<String, Value>, props: &HashMap<String, String>) {
    let Some(start) = timer_usec(props.get("InactiveExitTimestampMonotonic")) else {
        return;
    };
    let mut end = timer_usec(props.get("InactiveEnterTimestampMonotonic")).unwrap_or(0);
    if props.get("SubState").map(String::as_str) == Some("exited") {
        end = timer_usec(props.get("ActiveEnterTimestampMonotonic")).unwrap_or(0);
    }
    if end < start {
        map.insert(
            "JobResult".to_string(),
            Value::String("running".to_string()),
        );
        return;
    }
    let result = props
        .get("Result")
        .map(|v| Value::String(v.clone()))
        .unwrap_or(Value::Null);
    map.insert("JobResult".to_string(), result);
    map.insert(
        "JobDurationUSec".to_string(),
        Value::Number((end - start).into()),
    );
    if let Some(status) = props
        .get("ExecMainStatus")
        .and_then(|v| v.trim().parse::<i64>().ok())
    {
        map.insert("JobExitStatus".to_string(), Value::Number(status.into()));
    }
}

fn parse_show_blocks(output: &str) -> HashMap<String, HashMap<String, String>> {
    // systemctl show prints one block per unit separated by a blank
    // line, with properties in no guaranteed order (Id is not first),
    // so collect each block before keying it by Id.
    let mut result: HashMap<String, HashMap<String, String>> = HashMap::new();
    for block in output.split("\n\n") {
        let mut props: HashMap<String, String> = HashMap::new();
        for line in block.lines() {
            if let Some((k, v)) = line.split_once('=') {
                props.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        if let Some(id) = props.get("Id").cloned() {
            result.insert(id, props);
        }
    }
    result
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
    fn timer_span_parsing_and_formatting() {
        assert_eq!(parse_systemd_span("15min"), Some(900_000_000));
        assert_eq!(parse_systemd_span("40min 53.771880s"), Some(2_453_771_880));
        assert_eq!(parse_systemd_span("infinity"), None);
        assert_eq!(parse_systemd_span("0"), Some(0));
        assert_eq!(format_timer_span(900_000_000), "15m");
        assert_eq!(format_timer_span(3_600_000_000), "1h");
        assert_eq!(format_timer_span(90_000_000), "1m30s");
        assert_eq!(format_timer_span(30_000_000), "30s");
    }

    #[test]
    fn timer_details_from_systemctl_props() {
        let mut props: HashMap<String, Vec<String>> = HashMap::new();
        props.insert("Result".into(), vec!["success".into()]);
        props.insert(
            "TimersCalendar".into(),
            vec!["{ OnCalendar=*-*-* 06:00:00 ; next_elapse=Wed 2026-12-31 06:00:00 UTC }".into()],
        );
        props.insert(
            "TimersMonotonic".into(),
            vec!["{ OnBootUSec=15min ; next_elapse=15min }".into()],
        );
        props.insert(
            "LastTriggerUSec".into(),
            vec!["Wed 2026-12-30 20:13:07 UTC".into()],
        );
        props.insert(
            "NextElapseUSecRealtime".into(),
            vec!["Wed 2026-12-31 06:00:00 UTC".into()],
        );
        props.insert("NextElapseUSecMonotonic".into(), vec!["10min".into()]);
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
        assert_eq!(
            map["LastTriggerUSec"].as_i64().unwrap(),
            parse_systemd_date("Wed 2026-12-30 20:13:07 UTC").unwrap()
        );
        assert_eq!(map["NextElapseUSec"].as_i64().unwrap(), 1_200_000_000);
    }

    #[test]
    fn timer_job_details() {
        let mut map = Map::new();
        let props: HashMap<String, String> = [
            ("SubState", "dead"),
            ("Result", "success"),
            ("ExecMainStatus", "0"),
            ("InactiveExitTimestampMonotonic", "1000000"),
            ("InactiveEnterTimestampMonotonic", "3500000"),
            ("ActiveEnterTimestampMonotonic", "0"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        add_timer_job_details(&mut map, &props);
        assert_eq!(map["JobResult"], Value::String("success".into()));
        assert_eq!(map["JobDurationUSec"].as_i64().unwrap(), 2_500_000);
        assert_eq!(map["JobExitStatus"].as_i64().unwrap(), 0);

        let mut running = Map::new();
        let mut props = props.clone();
        props.insert("InactiveEnterTimestampMonotonic".into(), "0".into());
        add_timer_job_details(&mut running, &props);
        assert_eq!(running["JobResult"], Value::String("running".into()));
        assert!(!running.contains_key("JobDurationUSec"));
    }

    #[test]
    fn show_blocks_keyed_by_id_regardless_of_order() {
        let out = "MemoryCurrent=[not set]\nId=a.service\nActiveState=active\nActiveEnterTimestamp=@1798064216\n\nMemoryCurrent=1024\nId=b.service\nActiveState=inactive\nActiveEnterTimestamp=\n";
        let blocks = parse_show_blocks(out);
        assert_eq!(blocks["a.service"]["ActiveState"], "active");
        assert_eq!(blocks["a.service"]["MemoryCurrent"], "[not set]");
        assert_eq!(blocks["b.service"]["MemoryCurrent"], "1024");
    }
}
