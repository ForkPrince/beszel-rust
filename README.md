<div align="center">

# beszel-agent

A Rust rewrite of the [Beszel](https://beszel.dev) agent. Lightweight system metrics, reported over SSH or WebSocket.

</div>

This repo contains a Rust rewrite of the Beszel agent. The hub and the original Go agent live in their own repositories.

## Install

Static Linux builds for amd64, arm64, armv7, armv6, armv5, riscv64, ppc64le and 386 (glibc and musl), macOS builds for amd64 and arm64, and Windows builds for amd64, arm64 and 386 are published on the rolling `latest` release. The install script sets up a systemd/OpenRC service on Linux and a launchd daemon on macOS.

```sh
curl -fsSL https://raw.githubusercontent.com/ForkPrince/beszel-rust/main/scripts/install.sh | sudo sh -s -- -k "ssh-ed25519 AAAA... hub"
```

Common options:

- `-t "$TOKEN" -url http://hub.example.com:8090` for a WebSocket setup
- `--auto-update true` for daily updates
- `-u` to uninstall

`beszel-agent update` updates the binary from the rolling `latest` release with checksum verification. Re-running the install script updates the binary and keeps your existing config in `/opt/beszel-agent/env`.

## Docker

```sh
docker run -d --name beszel-agent --network host \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v beszel_agent_data:/var/lib/beszel-agent \
  -e KEY="ssh-ed25519 AAAA... hub" \
  ghcr.io/forkprince/beszel-rust:latest
```

### NVIDIA GPU

Use `ghcr.io/forkprince/beszel-rust/nvidia` for NVIDIA GPUs. A distroless `:slim` tag is also published.

- Needs the NVIDIA Container Toolkit on the host and a device reservation
- Uses `nvidia-smi` by default
- Set `GPU_COLLECTOR=nvml` to use NVML, which lets idle GPUs enter RTD3 power saving

See [docker-compose.nvidia.yml](docker-compose.nvidia.yml) for a full example. The same GPU collectors work outside Docker when `nvidia-smi` or `libnvidia-ml.so.1` is available on the host.

## Usage

```sh
# Listen for the hub over SSH.
beszel-agent -k "ssh-ed25519 AAAA... hub" -l :45876

# Connect out to the hub over WebSocket.
beszel-agent -k "$(cat key.pub)" -u http://hub.example.com:8090 -t "$TOKEN"

# Utilities
beszel-agent --version
beszel-agent fingerprint [view|reset]
beszel-agent health
```

## Configuration

The agent reads the same environment variables as the original Go agent. `BESZEL_AGENT_` prefixed names take precedence.

| Variable | Purpose |
| --- | --- |
| `KEY` / `KEY_FILE` | Hub public key for SSH mode |
| `TOKEN` / `TOKEN_FILE` | Hub token for WebSocket mode |
| `HUB_URL` | Hub URL for WebSocket mode |
| `LISTEN` / `PORT` | Address or port to listen on |
| `HUB_HEADERS` | Extra headers for the WebSocket connection |
| `CA_CERT_FILE` | Custom CA certificate |
| `DATA_DIR` | Agent data directory |
| `DISABLE_SSH` | Disable the SSH listener |
| `SYSTEM_NAME` | Override the reported system name |
| `LOG_LEVEL` | Logging level |

For Proxmox VE guest monitoring, set `PROXMOX_TOKEN`. Optional: `PROXMOX_URL`, `PROXMOX_NODE`, `PROXMOX_INSECURE_TLS`.

Set `DOCKER_STOPPED_CONTAINERS=true` to include stopped Docker containers.

## Build

```sh
cargo build
cargo test
```

## Compatibility

- Works with Beszel hubs over SSH or WebSocket, with the same request actions as the Go agent.
- Supports container logs and info, SMART data, systemd info and logs, ZFS data, network monitors, package updates and Proxmox guest details.
- Identifies over SSH as `SSH-2.0-beszel_0.22.0` and uses CBOR for request and response payloads.

## Known limits

- `BESZEL_AGENT_ALL_PROXY` / `ALL_PROXY` support `socks5://` and `socks5h://` proxies for the hub WebSocket connection.

## License

MIT. See [LICENSE](LICENSE).
