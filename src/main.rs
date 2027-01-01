//! `beszel-agent` command line entry point.

use beszel_agent::agent::Agent;
use beszel_agent::config::{get_address, get_data_dir, get_env, get_network};
use beszel_agent::fingerprint::{delete_fingerprint, get_fingerprint};
use beszel_agent::health;
use beszel_agent::protocol::{parse_keys, run_connection_manager, ServerOptions};
use beszel_agent::VERSION;
use clap::{Arg, ArgAction, Command};
use log::LevelFilter;
use russh::keys::PublicKey;
use std::sync::Arc;

struct GoLogger {
    filter: LevelFilter,
}

impl log::Log for GoLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= self.filter
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        use std::io::Write;
        let (year, month, day, hour, minute, second) = log_timestamp();
        let _ = writeln!(
            std::io::stderr().lock(),
            "{year:04}/{month:02}/{day:02} {hour:02}:{minute:02}:{second:02} {} {}",
            record.level(),
            record.args()
        );
    }

    fn flush(&self) {}
}

#[cfg(not(windows))]
fn log_timestamp() -> (i32, i32, i32, i32, i32, i32) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        // time_t is c_long: i32 on 32-bit targets (armv7).
        // (libc::time_t is deprecated on musl.)
        .map(|d| d.as_secs() as libc::c_long)
        .unwrap_or(0);
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&now, &mut tm) };
    (
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    )
}

#[cfg(windows)]
fn log_timestamp() -> (i64, i64, i64, i64, i64, i64) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (
        year,
        month,
        day,
        (tod / 3600) as i64,
        ((tod % 3600) / 60) as i64,
        (tod % 60) as i64,
    )
}

fn init_logging() {
    let level = get_env("LOG_LEVEL")
        .unwrap_or_else(|| "info".to_string())
        .to_lowercase();
    let filter = match level.as_str() {
        "debug" => LevelFilter::Debug,
        "warn" => LevelFilter::Warn,
        "error" => LevelFilter::Error,
        _ => LevelFilter::Info,
    };
    // Match the Go agent's slog text format:
    //   2026/12/23 17:41:54 INFO message key=value
    static LOGGER: std::sync::OnceLock<GoLogger> = std::sync::OnceLock::new();
    if log::set_logger(LOGGER.get_or_init(|| GoLogger { filter })).is_ok() {
        log::set_max_level(filter);
    }
}
fn cli() -> Command {
    Command::new("beszel-agent")
        .about("Monitoring agent for the Beszel hub")
        .disable_version_flag(true)
        .arg(
            Arg::new("key")
                .short('k')
                .long("key")
                .value_name("key")
                .num_args(1)
                .help("Public key(s) for SSH authentication: inline key material or path to a key file"),
        )
        .arg(
            Arg::new("listen")
                .short('l')
                .long("listen")
                .value_name("listen")
                .num_args(1)
                .help("Address or port to listen on"),
        )
        .arg(
            Arg::new("url")
                .short('u')
                .long("url")
                .value_name("url")
                .num_args(1)
                .help("URL of the Beszel hub"),
        )
        .arg(
            Arg::new("token")
                .short('t')
                .long("token")
                .value_name("token")
                .num_args(1)
                .help("Token to use for authentication"),
        )
        .arg(
            Arg::new("china-mirrors")
                .short('c')
                .long("china-mirrors")
                .action(ArgAction::SetTrue)
                .help("Use mirror for update instead of GitHub"),
        )
        .arg(
            Arg::new("version")
                .short('v')
                .long("version")
                .action(ArgAction::SetTrue)
                .help("Show version information"),
        )
        .subcommand(Command::new("health").about("Check if the agent is running"))
        .subcommand(
            Command::new("fingerprint")
                .about("View or reset the agent fingerprint")
                .arg(
                    Arg::new("command")
                        .value_name("view|reset")
                        .index(1)
                        .num_args(0..=1),
                ),
        )
        .subcommand(Command::new("update").about("Update to the latest version"))
}

/// Convert pflag-era single-dash long flags (`-key`) to clap style (`--key`).
fn preprocess_args(args: Vec<String>) -> Vec<String> {
    const FLAGS: [&str; 4] = ["key", "listen", "url", "token"];
    args.into_iter()
        .map(|arg| {
            for flag in FLAGS {
                let single = format!("-{flag}");
                let double = format!("--{flag}");
                if arg == single {
                    return double;
                }
                if let Some(rest) = arg.strip_prefix(&format!("{single}=")) {
                    return format!("{double}={rest}");
                }
            }
            arg
        })
        .collect()
}

fn fingerprint_usage(program: &str) -> String {
    format!(
        "Usage: {program} fingerprint [view|reset]\n\nCommands:\n  view   Print fingerprint (default)\n  reset  Reset saved fingerprint\n"
    )
}

fn handle_fingerprint(command: Option<&str>) -> i32 {
    let sub = command.unwrap_or("");
    match sub {
        "" | "view" => match get_data_dir(&[]) {
            Ok(dir) => {
                let dir = dir.to_string_lossy().to_string();
                println!("{}", get_fingerprint(&dir, "", ""));
                0
            }
            Err(err) => {
                eprintln!("{err}");
                1
            }
        },
        "help" | "-h" | "--help" => {
            print!("{}", fingerprint_usage(&std::env::args().next().unwrap_or_default()));
            0
        }
        "reset" => {
            let dir = match get_data_dir(&[]) {
                Ok(dir) => dir,
                Err(err) => {
                    eprintln!("{err}");
                    return 1;
                }
            };
            let dir = dir.to_string_lossy().to_string();
            match delete_fingerprint(&dir) {
                Ok(()) => {
                    println!("Fingerprint reset. A new one will be generated on next start.");
                    0
                }
                Err(err) => {
                    eprintln!("{err}");
                    1
                }
            }
        }
        other => {
            eprintln!(
                "Unknown command: {other:?}\n\n{}",
                fingerprint_usage(&std::env::args().next().unwrap_or_default())
            );
            1
        }
    }
}

/// Parse inline key material, falling back to reading the value as a file.
fn parse_key_or_file(value: &str) -> Result<Vec<PublicKey>, String> {
    match parse_keys(value) {
        Ok(keys) => Ok(keys),
        Err(parse_err) => {
            let data = std::fs::read_to_string(value).map_err(|read_err| {
                format!("invalid inline key or unreadable key file: {parse_err}\n{read_err}")
            })?;
            parse_keys(&data).map_err(|err| format!("invalid key file {value:?}: {err}"))
        }
    }
}

fn load_public_keys(key_flag: Option<&String>) -> Result<Vec<PublicKey>, String> {
    if let Some(key) = key_flag.filter(|k| !k.is_empty()) {
        return parse_key_or_file(key);
    }
    if let Some(key) = get_env("KEY").filter(|k| !k.is_empty()) {
        return parse_keys(&key);
    }
    let Some(key_file) = get_env("KEY_FILE") else {
        return Err("no key provided: must set -key flag, KEY env var, or KEY_FILE env var. Use 'beszel-agent help' for usage".to_string());
    };
    let contents = std::fs::read_to_string(&key_file)
        .map_err(|err| format!("failed to read key file: {err}"))?;
    parse_keys(&contents)
}

async fn run_agent(options: ServerOptions) -> Result<(), String> {
    let data_dir = match get_data_dir(&[]) {
        Ok(dir) => dir.to_string_lossy().to_string(),
        Err(err) => {
            log::warn!("Data directory not found err={err}");
            String::new()
        }
    };
    log::info!("Data directory path={data_dir}");

    let agent = Agent::new(Some(data_dir), options.keys.clone()).await;
    agent.set_server_addr(options.addr.clone());
    run_connection_manager(Arc::new(agent), options).await
}

fn main() {
    beszel_agent::install_tls_provider();
    init_logging();
    let raw_args: Vec<String> = std::env::args().collect();
    let args = preprocess_args(raw_args);
    let matches = cli().get_matches_from(args);

    // Subcommands that do not need the async runtime.
    match matches.subcommand() {
        Some(("health", _)) => {
            std::process::exit(match health::check() {
                Ok(()) => {
                    print!("ok");
                    0
                }
                Err(err) => {
                    eprintln!("{err}");
                    1
                }
            });
        }
        Some(("fingerprint", sub)) => {
            let command = sub.get_one::<String>("command").map(String::as_str);
            std::process::exit(handle_fingerprint(command));
        }
        Some(("update", _)) => {
            let use_mirror = matches.get_flag("china-mirrors");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            std::process::exit(
                match runtime.block_on(beszel_agent::update::update(use_mirror)) {
                    Ok(_) => 0,
                    Err(err) => {
                        eprintln!("Update failed: {err}");
                        1
                    }
                },
            );
        }
        _ => {}
    }

    if matches.get_flag("version") {
        println!("beszel-agent {VERSION}");
        return;
    }

    // Flags override the environment for the values the Go agent supports.
    if let Some(url) = matches.get_one::<String>("url") {
        std::env::set_var("HUB_URL", url);
    }
    if let Some(token) = matches.get_one::<String>("token") {
        std::env::set_var("TOKEN", token);
    }

    let keys = match load_public_keys(matches.get_one::<String>("key")) {
        Ok(keys) => keys,
        Err(err) => {
            if cfg!(windows) {
                // WinGet launches the executable without configuration during
                // validation; exit successfully there.
                eprintln!("Failed to load public keys: {err}");
                return;
            }
            eprintln!("Failed to load public keys: {err}");
            std::process::exit(1);
        }
    };

    let listen = matches
        .get_one::<String>("listen")
        .cloned()
        .unwrap_or_default();
    let addr = get_address(&listen);
    let network = get_network(&addr);
    let options = ServerOptions {
        addr,
        network,
        keys,
    };

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(16)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("Failed to create runtime: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = runtime.block_on(run_agent(options)) {
        eprintln!("Failed to start: {err}");
        std::process::exit(1);
    }
}
