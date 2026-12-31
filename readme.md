# beszel-agent

The Rust agent for [Beszel](https://beszel.dev), a lightweight server monitoring
platform. It runs on each monitored system and reports metrics to a Beszel hub,
over SSH or by connecting out to the hub over WebSocket.

This repository holds only the Rust agent. The hub and the original Go agent
live in their own repositories.

## Install

Static Linux amd64, arm64, armv7 and riscv64 builds (glibc and musl), plus
Windows amd64/arm64 (`.exe`) and macOS arm64/amd64 builds, are published to
the rolling `latest` release. On Linux, install or update with:

```sh
curl -fsSL https://raw.githubusercontent.com/ForkPrince/beszel-rust/main/scripts/install.sh | sudo sh -s -- -k "ssh-ed25519 AAAA... hub"
```

Add `-t "$TOKEN" -url http://hub.example.com:8090` for WebSocket setups,
`--auto-update true` for daily updates, or `-u` to uninstall. `beszel-agent update`
self-updates from the rolling `latest` release (checksum-verified). Re-running
the script updates the binary and preserves the existing configuration in
`/opt/beszel-agent/env`.

On Windows, download `beszel-agent-windows-amd64.exe` (or `-arm64.exe`) from
the `latest` release and run it with `-k "ssh-ed25519 AAAA... hub"`, or
register it as a service named `beszel-agent` (for example with `sc.exe
create beszel-agent binPath= "C:\beszel-agent\beszel-agent.exe -k ..."`)
so `beszel-agent update` can restart it. On macOS, download
`beszel-agent-darwin-arm64` (Apple silicon) or `-amd64` (Intel), make it
executable, and run it the same way; a launchd job labelled
`com.beszel.agent` is restarted by `beszel-agent update` when present.

## Docker

```sh
docker run -d --name beszel-agent --network host \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v beszel_agent_data:/var/lib/beszel-agent \
  -e KEY="ssh-ed25519 AAAA... hub" \
  ghcr.io/forkprince/beszel-rust:latest
```

### NVIDIA GPU

`ghcr.io/forkprince/beszel-rust/nvidia` (and `:slim`, a distroless
variant) is the alternative to `henrygd/beszel-agent-nvidia`. It needs
the NVIDIA Container Toolkit on the host and a device reservation; see
[docker-compose.nvidia.yml](docker-compose.nvidia.yml). GPU metrics are
collected with `nvidia-smi` by default; set `GPU_COLLECTOR=nvml` to use
NVML instead, which lets idle GPUs enter RTD3 power saving. The same
collectors work outside Docker when `nvidia-smi`/`libnvidia-ml.so.1`
are present on the host.

## Build and test

```sh
cargo build
cargo test
```

## Usage

```sh
# Listen for the hub over SSH, with an inline public key or a key file.
beszel-agent -k "ssh-ed25519 AAAA... hub" -l :45876

# Or dial out to the hub over WebSocket.
beszel-agent -k "$(cat key.pub)" -u http://hub.example.com:8090 -t "$TOKEN"

# Utilities
beszel-agent --version
beszel-agent fingerprint [view|reset]
beszel-agent health
```

The agent reads the same environment variables as the original Go agent:
`KEY`, `KEY_FILE`, `TOKEN`, `TOKEN_FILE`, `HUB_URL`, `HUB_HEADERS`,
`CA_CERT_FILE`, `LISTEN`, `PORT`, `NETWORK`, `DATA_DIR`, `DISABLE_SSH`,
`SYSTEM_NAME`, `LOG_LEVEL` and others. `BESZEL_AGENT_` prefixed names take
precedence over the unprefixed ones.

## Layout

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | CLI flags and subcommands, key loading, startup. |
| `src/protocol.rs` | SSH server, WebSocket client, connection manager. |
| `src/agent.rs` | Runtime state, stats gathering and caching, request handlers. |
| `src/wire.rs` | CBOR wire types and key-as-int encoders. |
| `src/config.rs` | Environment, durations, addresses, tokens, headers. |
| `src/fingerprint.rs` | Stable system fingerprint and its saved file. |
| `src/health.rs` | Health file written for `beszel-agent health`. |
| `src/monitoring/` | CPU, memory, disk, network, sensors, Docker, systemd, SMART, packages, ZFS/Btrfs, network monitors, host info. |

## Protocol compatibility

- SSH server: identifies as `SSH-2.0-beszel_0.22.0`, accepts public-key auth
  for the configured keys, has no PTY, and drops idle sessions after 70
  seconds. Each session carries a CBOR `HubRequest` and answers with the legacy
  typed `AgentResponse` fields. Hubs older than 0.13 get the one-shot stats
  payload, as does a malformed request.
- WebSocket client: connects to `api/beszel/agent-connect`, sends `X-Token`
  and `X-Beszel` plus `HUB_HEADERS`, checks the hub's SSH signature over the
  token, and replies with a direct payload or an `AgentResponse` when the
  request has an ID.
- Request actions match the Go agent: GetData, CheckFingerprint,
  GetContainerLogs/Info, GetSmartData, GetSystemdInfo/Logs, GetZfsData,
  SyncNetworkMonitors, GetPackageUpdates, GetProxmoxGuestDetails.
- Proxmox VE guest monitoring is enabled with `PROXMOX_TOKEN` (plus optional
  `PROXMOX_URL`, `PROXMOX_NODE`, `PROXMOX_INSECURE_TLS`), and stopped Docker
  containers can be reported with `DOCKER_STOPPED_CONTAINERS=true`, matching
  the Go agent 0.22.0.

## Known gaps

- None on Linux. `BESZEL_AGENT_ALL_PROXY` / `ALL_PROXY` (socks5/socks5h, with
  `NO_PROXY` bypass) is honoured for the hub WebSocket connection, matching
  the Go agent.
- Windows temperature/fan sensors do not use the Go agent's
  LibreHardwareMonitor helper; only sensors exposed by the OS are reported,
  and SMART needs a `smartctl.exe` on `PATH` (none is embedded).

## License

MIT. See [LICENSE](LICENSE).
