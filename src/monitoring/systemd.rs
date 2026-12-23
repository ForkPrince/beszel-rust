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
        if get_env("SKIP_SYSTEMD").map(|v| v == "true").unwrap_or(false) {
            return None;
        }
        if !is_available() {
            return None;
        }
        // Confirm systemd is actually responding.
        if run_command("systemctl", &["show", "--property=Version", "--value"], Duration::from_secs(2))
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
            if !patterns.iter().any(|p| {
                crate::monitoring::wildcard_match(p, unit)
            }) {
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
            let active = block
                .get("ActiveState")
                .cloned()
                .unwrap_or(fallback_active);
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
            let sub_state = match sub.as_str() {
                "dead" => 0,
                "running" => 1,
                "exited" => 2,
                "failed" => 3,
                _ => 4,
            };
            let parse_mem = |key: &str| -> u64 {
                block
                    .get(key)
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v != u64::MAX)
                    .unwrap_or(0)
            };
            let mem = parse_mem("MemoryCurrent");
            let mem_peak_raw = parse_mem("MemoryPeak");
            let mem_peak = mem_peak_raw.max(mem);
            let cpu_ns = parse_mem("CPUUsageNSec");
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
            let entry = self.cache.entry(unit.clone()).or_insert_with(|| SystemdService {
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
        // Property set the hub frontend renders, matching the Go agent's
        // dbus unit properties plus its service-property additions.
        let output = run_command(
            "systemctl",
            &[
                "show",
                &unit,
                "--no-pager",
                "--timestamp=unix",
                "--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,UnitFilePreset,FragmentPath,Documentation,Wants,Requires,RequiredBy,After,Before,Conflicts,ActiveEnterTimestamp,ActiveExitTimestamp,InactiveEnterTimestamp,InactiveExitTimestamp,MainPID,ExecMainPID,TasksCurrent,TasksMax,MemoryCurrent,MemoryPeak,MemoryLimit,CPUUsageNSec,NRestarts,ExecMainStartTimestamp,Result",
            ],
            Duration::from_millis(3000),
        )
        .await
        .map_err(|e| e.to_string())?;
        if !output.2 && output.0.trim().is_empty() {
            return Err(output.1.trim().to_string());
        }
        const ARRAY_KEYS: [&str; 7] = [
            "Documentation", "Wants", "Requires", "RequiredBy", "After", "Before", "Conflicts",
        ];
        let mut map = Map::new();
        for line in output.0.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            // Go renames this one when adding service properties.
            let key = if k == "ExecMainStartTimestamp" {
                "ExecMainStartTimestampRealtime"
            } else {
                k
            };
            let json_val = if v.is_empty() && k.contains("Timestamp") {
                Value::Number(0.into())
            } else if v == "[not set]" || v == "infinity" {
                // dbus reports MaxUint64, which Go maps to nil.
                Value::Null
            } else if let Some(secs) = v.strip_prefix('@') {
                // dbus timestamps are microseconds since the epoch.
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
            };
            map.insert(key.to_string(), json_val);
        }
        Ok(Value::Object(map))
    }

    pub async fn logs(&self, service_name: &str) -> Result<String, String> {
        if !self.logs_enabled {
            return Err("systemd logs disabled".to_string());
        }
        let unit = unit_name(service_name);
        if !self.cache.contains_key(&unit)
            && !self.cache.values().any(|s| s.name == service_name)
        {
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
    fn show_blocks_keyed_by_id_regardless_of_order() {
        let out = "MemoryCurrent=[not set]\nId=a.service\nActiveState=active\nActiveEnterTimestamp=@1798064216\n\nMemoryCurrent=1024\nId=b.service\nActiveState=inactive\nActiveEnterTimestamp=\n";
        let blocks = parse_show_blocks(out);
        assert_eq!(blocks["a.service"]["ActiveState"], "active");
        assert_eq!(blocks["a.service"]["MemoryCurrent"], "[not set]");
        assert_eq!(blocks["b.service"]["MemoryCurrent"], "1024");
    }
}
