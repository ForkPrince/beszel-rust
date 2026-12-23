# beszel-agent

The Rust agent for [Beszel](https://beszel.dev), a lightweight server monitoring
platform. It runs on each monitored system and reports metrics to a Beszel hub,
either over SSH or by connecting out to the hub via WebSocket.

This repository contains only the Rust agent. The hub and the original Go agent
are maintained separately.

## Build and test

```sh
cargo build
cargo test
```

## Usage

```sh
# Start with an SSH public key (inline or a file) and the default listener.
beszel-agent -k "ssh-ed25519 AAAA... hub" -l :45876

# Or connect out to a hub over WebSocket.
beszel-agent -k "$(cat key.pub)" -u http://hub.example.com:8090 -t "$TOKEN"

# Utilities
beszel-agent --version
beszel-agent fingerprint [view|reset]
beszel-agent health
```

Configuration is read from the same environment variables as the original Go
agent (`KEY`, `KEY_FILE`, `TOKEN`, `TOKEN_FILE`, `HUB_URL`, `HUB_HEADERS`,
`CA_CERT_FILE`, `LISTEN`, `PORT`, `NETWORK`, `DATA_DIR`, `DISABLE_SSH`,
`SYSTEM_NAME`, `LOG_LEVEL`, ...). `BESZEL_AGENT_` prefixed variables take
precedence over the unprefixed names.

## Layout

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | CLI flags/subcommands, key loading, startup. |
| `src/protocol.rs` | SSH server, WebSocket client, connection manager. |
| `src/agent.rs` | Runtime state, stats gathering/caching, request handlers. |
| `src/wire.rs` | CBOR wire types and key-as-int encoders. |
| `src/config.rs` | Environment, durations, addresses, tokens, headers. |
| `src/fingerprint.rs` | Stable system fingerprint and its persisted file. |
| `src/health.rs` | Health file written for `beszel-agent health`. |
| `src/monitoring/` | CPU, memory, disk, network, sensors, Docker, systemd, SMART, packages, ZFS/Btrfs, network monitors, host info. |

## Protocol compatibility

- SSH server: `SSH-2.0-beszel_0.21.2`, public-key auth against the configured
  keys, no PTY, 70 second idle timeout. Sessions carry a CBOR `HubRequest`;
  responses use the legacy typed `AgentResponse` fields. Hubs older than
  0.13 receive the one-shot stats payload; a malformed request falls back to
  it as well.
- WebSocket client: connects to `api/beszel/agent-connect`, sends
  `X-Token`/`X-Beszel` plus `HUB_HEADERS`, verifies the hub's SSH signature
  over the token, and answers requests with either a direct payload or an
  `AgentResponse` when the request carries an ID.
- Request actions match the original Go agent: GetData, CheckFingerprint,
  GetContainerLogs/Info, GetSmartData, GetSystemdInfo/Logs, GetZfsData,
  SyncNetworkMonitors, GetPackageUpdates.

## Known gaps

- Hubs older than 0.12 expect the legacy JSON one-shot payload. This build
  logs a warning and sends CBOR instead.
- `BESZEL_AGENT_ALL_PROXY`/`ALL_PROXY` dialing is not implemented.
- The `update` subcommand does not self-update; it reports that updates are
  managed externally.

## License

MIT. See [LICENSE](LICENSE).
