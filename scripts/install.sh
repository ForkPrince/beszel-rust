#!/bin/sh
# Install script for the Rust Beszel agent (ForkPrince/beszel-rust).
#
#   curl -fsSL https://raw.githubusercontent.com/ForkPrince/beszel-rust/main/scripts/install.sh | sh -s -- -k "ssh-ed25519 AAAA... hub"
#
# Downloads the beszel-agent-<platform>-<arch> binary from the GitHub
# release (the rolling "latest" development build by default), verifies
# its SHA-256 against the release checksums file or the GitHub API asset
# digest, and installs it as a systemd/OpenRC service on Linux (running
# as the dedicated "beszel" user) or a launchd daemon on macOS,
# mirroring the upstream Go agent layout:
#   /opt/beszel-agent/beszel-agent   binary
#   /opt/beszel-agent/env            KEY/TOKEN/HUB_URL/PORT (mode 640)
#   /var/lib/beszel-agent            data directory (fingerprint, state)
#
# --auto-update installs a
# daily timer/cron job that re-runs this script, which preserves the
# existing configuration.
set -eu

REPO="ForkPrince/beszel-rust"
SCRIPT_URL="https://raw.githubusercontent.com/$REPO/main/scripts/install.sh"
GITHUB_URL="https://github.com"
API_URL="https://api.github.com"

# Root prefix for testing: when set, every absolute path is placed under
# it and user creation / service control are skipped.
ROOT="${BESZEL_AGENT_ROOT:-}"
AGENT_DIR="$ROOT/opt/beszel-agent"
BIN_PATH="$AGENT_DIR/beszel-agent"
ENV_FILE="$AGENT_DIR/env"
DATA_DIR="$ROOT/var/lib/beszel-agent"
SYSTEMD_DIR="$ROOT/etc/systemd/system"
OPENRC_FILE="$ROOT/etc/init.d/beszel-agent"
LAUNCHD_DIR="$ROOT/Library/LaunchDaemons"
LAUNCHD_LABEL="com.beszel.agent"
AGENT_USER="beszel"

KEY=""
TOKEN=""
HUB_URL=""
PORT="45876"
VERSION="latest"
UNINSTALL=false
KEEP_DATA=false
AUTO_UPDATE_FLAG="" # empty = prompt, "true" = enable, "false" = skip
KEY_PROVIDED=false
PORT_PROVIDED=false
TOKEN_PROVIDED=false
HUB_URL_PROVIDED=false
INSTALL_STEP="starting"

fail() {
  echo "Error: $*" >&2
  exit 1
}

warn() {
  echo "Warning: $*" >&2
}

usage() {
  cat <<EOF
Beszel Agent (Rust) installation script

Usage: ./install.sh [options]

Options:
  -k                    : SSH key (required, or interactive if not provided)
  -p                    : Port (default: $PORT)
  -t                    : Token (optional, for WebSocket/universal-token setups)
  -url                  : Hub URL (optional, for WebSocket setups)
  -v, --version         : Release tag to install (default: latest)
  -u                    : Uninstall Beszel Agent
  --keep-data           : With -u, keep /var/lib/beszel-agent
  --auto-update [VALUE] : Control automatic daily updates
                          VALUE can be true (enable) or false (disable).
                          If not specified, will prompt.
  --mirror [URL]        : Use a GitHub proxy (e.g. for mainland China)
                          URL: optional custom proxy URL
  -h, --help            : Display this help message
EOF
}

require_value() {
  [ $# -ge 2 ] || fail "Missing value for $1"
}

ensure_trailing_slash() {
  case "$1" in
  */) printf '%s' "$1" ;;
  *) printf '%s/' "$1" ;;
  esac
}

# --- platform detection ---------------------------------------------------

# BESZEL_AGENT_OS / BESZEL_AGENT_ARCH override uname for testing.
detect_os() {
  case "${BESZEL_AGENT_OS:-$(uname -s)}" in
  Linux) echo "linux" ;;
  Darwin) echo "darwin" ;;
  *) fail "Unsupported platform: ${BESZEL_AGENT_OS:-$(uname -s)}. Published builds: Linux and macOS (darwin). For other platforms use the upstream Go agent installer: https://get.beszel.dev" ;;
  esac
}

detect_arch() {
  case "${BESZEL_AGENT_ARCH:-$(uname -m)}" in
  x86_64) echo "amd64" ;;
  aarch64 | arm64) echo "arm64" ;;
  armv7l | armv7*)
    [ "$(detect_os)" = "linux" ] || fail "Unsupported architecture for macOS: ${BESZEL_AGENT_ARCH:-$(uname -m)}. Published builds: amd64, arm64."
    echo "arm" ;;
  riscv64 | armv6l | armv6* | armv5* | ppc64le | i686 | i386)
    [ "$(detect_os)" = "linux" ] || fail "Unsupported architecture for macOS: ${BESZEL_AGENT_ARCH:-$(uname -m)}. Published builds: amd64, arm64."
    case "${BESZEL_AGENT_ARCH:-$(uname -m)}" in
    riscv64) echo "riscv64" ;;
    armv6l | armv6*) echo "arm6" ;;
    armv5*) echo "arm5" ;;
    ppc64le) echo "ppc64le" ;;
    *) echo "386" ;;
    esac
    ;;
  *) fail "Unsupported architecture: ${BESZEL_AGENT_ARCH:-$(uname -m)}. Published builds: amd64, arm64, arm (armv7, Linux), arm6, arm5, riscv64, ppc64le, 386 (Linux)." ;;
  esac
}

validate_platform() {
  detect_os >/dev/null
  detect_arch >/dev/null
}

init_system() {
  if [ "$(detect_os)" = "darwin" ]; then
    echo launchd
  elif [ -d "$ROOT/run/systemd/system" ] || { [ -z "$ROOT" ] && [ -d /run/systemd/system ]; }; then
    echo systemd
  elif command -v rc-service >/dev/null 2>&1 || [ -f "$OPENRC_FILE" ]; then
    echo openrc
  elif command -v systemctl >/dev/null 2>&1; then
    echo systemd
  else
    echo none
  fi
}

# --- existing configuration ----------------------------------------------
# Read KEY/TOKEN/HUB_URL/PORT from a previous install (our env file, or
# Environment= lines in an upstream Go-agent unit) so reinstalls and
# auto-updates preserve configuration unless flags override it.

read_existing_config() {
  if [ -f "$ENV_FILE" ]; then
    for name in KEY TOKEN HUB_URL PORT; do
      value=$(sed -n "s/^$name=\"\\(.*\\)\"$/\\1/p" "$ENV_FILE" | head -n 1)
      [ -n "$value" ] || value=$(sed -n "s/^$name=//p" "$ENV_FILE" | head -n 1)
      case "$name" in
      KEY) [ "$KEY_PROVIDED" = true ] || KEY="$value" ;;
      TOKEN) [ "$TOKEN_PROVIDED" = true ] || TOKEN="$value" ;;
      HUB_URL) [ "$HUB_URL_PROVIDED" = true ] || HUB_URL="$value" ;;
      PORT) [ "$PORT_PROVIDED" = true ] || { [ -n "$value" ] && PORT="$value"; } ;;
      esac
    done
  elif [ -f "$SYSTEMD_DIR/beszel-agent.service" ]; then
    unit="$SYSTEMD_DIR/beszel-agent.service"
    for name in KEY TOKEN HUB_URL PORT; do
      value=$(sed -n "s/^Environment=\"$name=\\(.*\\)\"$/\\1/p" "$unit" | head -n 1)
      case "$name" in
      KEY) [ "$KEY_PROVIDED" = true ] || KEY="$value" ;;
      TOKEN) [ "$TOKEN_PROVIDED" = true ] || TOKEN="$value" ;;
      HUB_URL) [ "$HUB_URL_PROVIDED" = true ] || HUB_URL="$value" ;;
      PORT) [ "$PORT_PROVIDED" = true ] || { [ -n "$value" ] && PORT="$value"; } ;;
      esac
    done
  fi
}

validate_value() {
  # Values land in a systemd EnvironmentFile / OpenRC export lines.
  case "$2" in
  *'"'* | *'\'* | *'
'*) fail "$1 contains characters that cannot be stored safely in the service configuration." ;;
  esac
}

# --- download + verify -----------------------------------------------------

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "No SHA-256 utility found (need sha256sum or shasum)."
  fi
}

# Expected digest: checksums.txt in the release if published, else the
# per-asset digest from the GitHub API.
expected_checksum() {
  file_name="$1"
  if curl -fsSL --connect-timeout 10 --max-time 60 \
    "$GITHUB_URL/$REPO/releases/download/$VERSION/checksums.txt" \
    -o "$TEMP_DIR/checksums.txt" 2>/dev/null; then
    sum=$(awk -v name="$file_name" '$2 == name { print $1 }' "$TEMP_DIR/checksums.txt")
    if [ -n "$sum" ]; then
      printf '%s' "$sum"
      return 0
    fi
  fi
  release_json=$(curl -fsSL --connect-timeout 10 --max-time 30 \
    "$API_URL/repos/$REPO/releases/tags/$VERSION") ||
    fail "Could not fetch release information for tag '$VERSION'. Try --mirror if GitHub is unreachable."
  printf '%s' "$release_json" | awk -v name="\"name\": \"$file_name\"" '
    index($0, name) { found = 1; next }
    found && /"digest": "sha256:/ {
      sub(/.*"digest": "sha256:/, ""); sub(/".*/, ""); print; exit
    }'
}

download_agent() {
  os=$(detect_os)
  arch=$(detect_arch)
  file_name="beszel-agent-$os-$arch"
  url="$GITHUB_URL/$REPO/releases/download/$VERSION/$file_name"
  echo "Downloading beszel-agent ($VERSION, $os/$arch)..."
  curl -fL# --retry 3 --retry-delay 2 --connect-timeout 10 \
    "$url" -o "$TEMP_DIR/$file_name" ||
    fail "Failed to download $url. Try --mirror if GitHub is unreachable."
  [ -s "$TEMP_DIR/$file_name" ] || fail "Downloaded binary is empty."

  expected=$(expected_checksum "$file_name")
  if [ -n "$expected" ]; then
    actual=$(sha256_of "$TEMP_DIR/$file_name")
    [ "$actual" = "$expected" ] ||
      fail "Checksum verification failed: $actual != $expected"
    echo "Checksum verified."
  else
    warn "No published checksum found for $file_name; skipping verification."
  fi
  DOWNLOADED="$TEMP_DIR/$file_name"
}

# --- service setup ---------------------------------------------------------

write_env_file() {
  validate_value KEY "$KEY"
  validate_value TOKEN "$TOKEN"
  validate_value HUB_URL "$HUB_URL"
  validate_value PORT "$PORT"
  mkdir -p "$AGENT_DIR"
  env_temp=$(mktemp "$AGENT_DIR/env.XXXXXX")
  {
    printf 'PORT="%s"\n' "$PORT"
    printf 'KEY="%s"\n' "$KEY"
    printf 'TOKEN="%s"\n' "$TOKEN"
    printf 'HUB_URL="%s"\n' "$HUB_URL"
    # Preserve any extra settings the user added to a previous env file.
    if [ -f "$ENV_FILE" ]; then
      grep -vE '^(PORT|KEY|TOKEN|HUB_URL)=' "$ENV_FILE" || true
    fi
  } >"$env_temp"
  if [ "$(detect_os)" = "darwin" ]; then
    # The launchd daemon runs as root; keep the key root-only.
    chmod 600 "$env_temp"
  else
    chmod 640 "$env_temp"
    if [ -z "$ROOT" ] && id -u "$AGENT_USER" >/dev/null 2>&1; then
      chown "root:$AGENT_USER" "$env_temp"
    fi
  fi
  mv -f "$env_temp" "$ENV_FILE"
}

detect_nvidia_devices() {
  for i in /dev/nvidia*; do
    [ -e "$i" ] && printf 'DeviceAllow=%s rw\n' "$i"
  done
  return 0
}

install_systemd_service() {
  mkdir -p "$SYSTEMD_DIR"
  nvidia_devices=$(detect_nvidia_devices)
  cat >"$SYSTEMD_DIR/beszel-agent.service" <<EOF
[Unit]
Description=Beszel Agent Service (Rust)
Wants=network-online.target
After=network-online.target

[Service]
EnvironmentFile=$ENV_FILE
# Environment="EXTRA_FILESYSTEMS=sdb"
ExecStart=$BIN_PATH
User=$AGENT_USER
Restart=on-failure
RestartSec=5
StateDirectory=beszel-agent

# Security/sandboxing settings
KeyringMode=private
LockPersonality=yes
ProtectClock=yes
ProtectHome=read-only
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectSystem=strict
PrivateTmp=yes
RemoveIPC=yes
RestrictSUIDSGID=true
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
UMask=0077
EOF
  if getent group systemd-journal >/dev/null 2>&1; then
    # Let the agent read the system journal for service logs.
    printf 'SupplementaryGroups=systemd-journal\n' >>"$SYSTEMD_DIR/beszel-agent.service"
  fi
  if [ -n "$nvidia_devices" ]; then
    printf '\n# NVIDIA device permissions\n%s\n' "$nvidia_devices" >>"$SYSTEMD_DIR/beszel-agent.service"
  fi
  cat >>"$SYSTEMD_DIR/beszel-agent.service" <<EOF

[Install]
WantedBy=multi-user.target
EOF
}

install_openrc_service() {
  mkdir -p "$(dirname "$OPENRC_FILE")"
  cat >"$OPENRC_FILE" <<EOF
#!/sbin/openrc-run

name="beszel-agent"
description="Beszel Agent Service (Rust)"
command="$BIN_PATH"
command_user="$AGENT_USER"
command_background="yes"
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/beszel-agent.log"
error_log="/var/log/beszel-agent.err"

start_pre() {
    checkpath -f -m 0644 -o $AGENT_USER:$AGENT_USER "\$output_log" "\$error_log"
    set -a
    . "$ENV_FILE"
    set +a
}

depend() {
    need net
    after firewall
}
EOF
  chmod +x "$OPENRC_FILE"
}

install_launchd_service() {
  mkdir -p "$LAUNCHD_DIR" "$ROOT/var/log"
  cat >"$LAUNCHD_DIR/$LAUNCHD_LABEL.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LAUNCHD_LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>set -a; . $ENV_FILE; set +a; exec $BIN_PATH</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>DATA_DIR</key>
        <string>$DATA_DIR</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>$ROOT/var/log/beszel-agent.log</string>
    <key>StandardErrorPath</key>
    <string>$ROOT/var/log/beszel-agent.err</string>
</dict>
</plist>
EOF
  chmod 644 "$LAUNCHD_DIR/$LAUNCHD_LABEL.plist"
}

prompt_auto_update() {
  printf "Enable daily automatic updates? [y/N] "
  read -r answer || answer=""
  case "$answer" in
  [Yy]*) AUTO_UPDATE_FLAG="true" ;;
  *) AUTO_UPDATE_FLAG="false" ;;
  esac
}

setup_auto_update() {
  init="$1"
  if [ -z "$AUTO_UPDATE_FLAG" ]; then
    if [ -t 0 ]; then
      prompt_auto_update
    else
      AUTO_UPDATE_FLAG="false"
    fi
  fi
  if [ "$AUTO_UPDATE_FLAG" != "true" ]; then
    return 0
  fi
  echo "Setting up daily automatic updates..."
  if [ "$init" = "launchd" ]; then
    mkdir -p "$LAUNCHD_DIR"
    cat >"$LAUNCHD_DIR/$LAUNCHD_LABEL.update.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LAUNCHD_LABEL.update</string>
    <key>ProgramArguments</key>
    <array>
        <string>$BIN_PATH</string>
        <string>update</string>
    </array>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>4</integer>
        <key>Minute</key>
        <integer>0</integer>
    </dict>
</dict>
</plist>
EOF
    chmod 644 "$LAUNCHD_DIR/$LAUNCHD_LABEL.update.plist"
    if [ -z "$ROOT" ]; then
      launchctl bootout "system/$LAUNCHD_LABEL.update" 2>/dev/null || true
      launchctl bootstrap system "$LAUNCHD_DIR/$LAUNCHD_LABEL.update.plist" 2>/dev/null ||
        warn "Could not enable the update daemon."
    fi
  elif [ "$init" = "systemd" ]; then
    cat >"$SYSTEMD_DIR/beszel-agent-update.service" <<EOF
[Unit]
Description=Update beszel-agent (Rust) if needed
Wants=beszel-agent.service

[Service]
Type=oneshot
ExecStart=$BIN_PATH update
EOF
    cat >"$SYSTEMD_DIR/beszel-agent-update.timer" <<EOF
[Unit]
Description=Run beszel-agent update daily

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=4h

[Install]
WantedBy=timers.target
EOF
    if [ -z "$ROOT" ]; then
      systemctl daemon-reload
      systemctl enable --now beszel-agent-update.timer >/dev/null 2>&1 ||
        warn "Could not enable the update timer."
    fi
  else
    cron_file="$ROOT/etc/cron.daily/beszel-agent-update"
    mkdir -p "$(dirname "$cron_file")"
    cat >"$cron_file" <<EOF
#!/bin/sh
$BIN_PATH update >/dev/null 2>&1
EOF
    chmod 755 "$cron_file"
  fi
  echo "Daily updates have been enabled."
}

# --- uninstall --------------------------------------------------------------

uninstall() {
  init=$(init_system)
  if [ "$init" = "launchd" ]; then
    if [ -z "$ROOT" ]; then
      launchctl bootout "system/$LAUNCHD_LABEL" 2>/dev/null || true
      launchctl bootout "system/$LAUNCHD_LABEL.update" 2>/dev/null || true
    fi
    rm -f "$LAUNCHD_DIR/$LAUNCHD_LABEL.plist" \
      "$LAUNCHD_DIR/$LAUNCHD_LABEL.update.plist"
    rm -f "$ROOT/var/log/beszel-agent.log" "$ROOT/var/log/beszel-agent.err"
  elif [ "$init" = "systemd" ]; then
    if [ -z "$ROOT" ]; then
      systemctl stop beszel-agent.service 2>/dev/null || true
      systemctl disable beszel-agent.service >/dev/null 2>&1 || true
      systemctl stop beszel-agent-update.timer 2>/dev/null || true
      systemctl disable beszel-agent-update.timer >/dev/null 2>&1 || true
    fi
    rm -f "$SYSTEMD_DIR/beszel-agent.service" \
      "$SYSTEMD_DIR/beszel-agent-update.service" \
      "$SYSTEMD_DIR/beszel-agent-update.timer"
    [ -n "$ROOT" ] || systemctl daemon-reload || true
  elif [ "$init" = "openrc" ]; then
    if [ -z "$ROOT" ]; then
      rc-service beszel-agent stop 2>/dev/null || true
      rc-update del beszel-agent default 2>/dev/null || true
    fi
    rm -f "$OPENRC_FILE" "$ROOT/etc/cron.daily/beszel-agent-update"
    rm -f "$ROOT/var/log/beszel-agent.log" "$ROOT/var/log/beszel-agent.err"
  fi

  rm -rf "$AGENT_DIR"
  if [ "$KEEP_DATA" = true ]; then
    echo "Keeping data directory $DATA_DIR."
  else
    rm -rf "$DATA_DIR"
  fi

  if [ -z "$ROOT" ] && [ "$(detect_os)" = "linux" ] && id -u "$AGENT_USER" >/dev/null 2>&1; then
    userdel "$AGENT_USER" 2>/dev/null || deluser "$AGENT_USER" 2>/dev/null ||
      warn "Could not remove the $AGENT_USER user."
  fi
  echo "Beszel Agent has been uninstalled successfully!"
}

# --- main -------------------------------------------------------------------

case "${1-}" in
-h | --help)
  usage
  exit 0
  ;;
esac

validate_platform

# Re-execute with sudo when not root (real installs only).
if [ -z "$ROOT" ] && [ "$(id -u)" != "0" ]; then
  if command -v sudo >/dev/null 2>&1; then
    # $0 may be "sh" when piped; in that case sudo cannot re-run us.
    case "$0" in
    */install.sh | install.sh) exec sudo sh "$0" "$@" ;;
    *) fail "This script must be run as root. Re-run with sudo, e.g.: curl -fsSL $SCRIPT_URL | sudo sh -s -- -k \"<key>\"" ;;
    esac
  else
    fail "This script must be run as root (or install sudo)."
  fi
fi

while [ $# -gt 0 ]; do
  case "$1" in
  -k)
    require_value "$@"
    shift
    KEY="$1"
    KEY_PROVIDED=true
    ;;
  -p)
    require_value "$@"
    shift
    PORT="$1"
    PORT_PROVIDED=true
    ;;
  -t)
    require_value "$@"
    shift
    TOKEN="$1"
    TOKEN_PROVIDED=true
    ;;
  -url)
    require_value "$@"
    shift
    HUB_URL="$1"
    HUB_URL_PROVIDED=true
    ;;
  -v | --version)
    require_value "$@"
    shift
    VERSION="$1"
    ;;
  -u) UNINSTALL=true ;;
  --keep-data) KEEP_DATA=true ;;
  --mirror | --mirror=* | --china-mirrors | --china-mirrors=*)
    case "$1" in
    *=*)
      proxy="${1#*=}"
      if [ -n "$proxy" ]; then
        GITHUB_URL="$(ensure_trailing_slash "$proxy")https://github.com"
        API_URL="$(ensure_trailing_slash "$proxy")https://api.github.com"
      fi
      ;;
    *)
      if [ -n "${2-}" ]; then
        case "$2" in
        -*) ;;
        *)
          GITHUB_URL="$(ensure_trailing_slash "$2")https://github.com"
          API_URL="$(ensure_trailing_slash "$2")https://api.github.com"
          shift
          ;;
        esac
      fi
      ;;
    esac
    ;;
  --auto-update | --auto-update=*)
    case "$1" in
    *=*)
      case "${1#*=}" in
      true) AUTO_UPDATE_FLAG="true" ;;
      false) AUTO_UPDATE_FLAG="false" ;;
      *) warn "Invalid --auto-update value '${1#*=}'; will prompt." ;;
      esac
      ;;
    *)
      case "${2-}" in
      true | false)
        AUTO_UPDATE_FLAG="$2"
        shift
        ;;
      *) AUTO_UPDATE_FLAG="true" ;;
      esac
      ;;
    esac
    ;;
  *)
    echo "Invalid option: $1" >&2
    usage >&2
    exit 1
    ;;
  esac
  shift
done

if [ "$UNINSTALL" = true ]; then
  uninstall
  exit 0
fi

command -v curl >/dev/null 2>&1 || fail "curl is required but not installed."

read_existing_config

if [ -z "$KEY" ]; then
  if [ -t 0 ]; then
    printf "Enter your SSH key: "
    read -r KEY || fail "No SSH key received. Supply -k for noninteractive installation."
  fi
  [ -n "$KEY" ] || fail "SSH key must not be empty. Supply -k \"<key>\"."
fi
KEY=$(printf '%s' "$KEY" | tr -d '\n')

INSTALL_STEP="configuring the service user"
if [ -z "$ROOT" ] && [ "$(detect_os)" = "linux" ]; then
  if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
    echo "Creating the dedicated $AGENT_USER user..."
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --home-dir /nonexistent --shell /bin/false "$AGENT_USER"
    elif command -v adduser >/dev/null 2>&1; then
      addgroup "$AGENT_USER" 2>/dev/null || true
      adduser -S -D -H -s /sbin/nologin -G "$AGENT_USER" "$AGENT_USER"
    else
      fail "Could not create the $AGENT_USER user (no useradd/adduser)."
    fi
  fi
  for group in docker disk; do
    if getent group "$group" >/dev/null 2>&1; then
      usermod -aG "$group" "$AGENT_USER" 2>/dev/null ||
        addgroup "$AGENT_USER" "$group" 2>/dev/null || true
    fi
  done
fi

INSTALL_STEP="creating installation directories"
mkdir -p "$AGENT_DIR" "$DATA_DIR"
if [ -z "$ROOT" ] && [ "$(detect_os)" = "linux" ]; then
  chown "$AGENT_USER:$AGENT_USER" "$AGENT_DIR" "$DATA_DIR" || true
fi
chmod 755 "$AGENT_DIR"
chmod 700 "$DATA_DIR" || true

INSTALL_STEP="downloading and verifying the agent"
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT INT TERM
download_agent

INSTALL_STEP="replacing the agent binary"
init=$(init_system)
staged=$(mktemp "$BIN_PATH.XXXXXX")
cp "$DOWNLOADED" "$staged"
chmod 755 "$staged"
if [ -z "$ROOT" ] && [ "$(detect_os)" = "linux" ]; then
  chown "$AGENT_USER:$AGENT_USER" "$staged" || true
fi

# Smoke-check the staged binary before replacing a working install.
if [ -z "$ROOT" ] || { [ "$(detect_os)" = "linux" ] && [ "$(uname -s)" = "Linux" ] && [ "$(detect_arch)" = "amd64" ]; }; then
  staged_version=$("$staged" --version 2>&1 || true)
  case "$staged_version" in
  beszel-agent\ *) echo "Downloaded $staged_version." ;;
  *) fail "Downloaded binary failed its --version smoke check (got: '$staged_version')." ;;
  esac
fi

if [ -f "$BIN_PATH" ]; then
  cp -p "$BIN_PATH" "$BIN_PATH.bak" || warn "Could not back up the existing binary."
  if [ -z "$ROOT" ]; then
    if [ "$init" = "systemd" ]; then
      systemctl stop beszel-agent.service 2>/dev/null || true
    elif [ "$init" = "openrc" ]; then
      rc-service beszel-agent stop 2>/dev/null || true
    elif [ "$init" = "launchd" ]; then
      launchctl bootout "system/$LAUNCHD_LABEL" 2>/dev/null || true
    fi
  fi
fi
mv -f "$staged" "$BIN_PATH"

# Persistent fingerprint needs a machine-id.
if [ -z "$ROOT" ] && [ "$(detect_os)" = "linux" ] && [ ! -s /etc/machine-id ] && [ -r /proc/sys/kernel/random/uuid ]; then
  tr -d '-' </proc/sys/kernel/random/uuid >/etc/machine-id || true
fi

INSTALL_STEP="configuring and starting the service"
write_env_file
case "$init" in
systemd) install_systemd_service ;;
openrc) install_openrc_service ;;
launchd) install_launchd_service ;;
none)
  warn "No systemd or OpenRC detected; binary and env file installed, but no service was created."
  warn "Run it manually with: set -a; . $ENV_FILE; set +a; $BIN_PATH"
  ;;
esac

setup_auto_update "$init"

if [ -z "$ROOT" ]; then
  if [ "$init" = "systemd" ]; then
    systemctl daemon-reload
    systemctl enable beszel-agent.service >/dev/null 2>&1 || true
    systemctl restart beszel-agent.service ||
      fail "Could not start the agent; check: journalctl -u beszel-agent"
    sleep 1
    [ "$(systemctl is-active beszel-agent.service 2>/dev/null)" = "active" ] ||
      fail "The agent service is not running; check: journalctl -u beszel-agent"
  elif [ "$init" = "openrc" ]; then
    rc-update add beszel-agent default >/dev/null 2>&1 || true
    rc-service beszel-agent restart ||
      fail "Could not start the agent; check /var/log/beszel-agent.err"
  elif [ "$init" = "launchd" ]; then
    launchctl bootout "system/$LAUNCHD_LABEL" 2>/dev/null || true
    launchctl bootstrap system "$LAUNCHD_DIR/$LAUNCHD_LABEL.plist" ||
      fail "Could not start the agent; check /var/log/beszel-agent.err"
    launchctl kickstart -k "system/$LAUNCHD_LABEL" 2>/dev/null || true
    sleep 1
    launchctl print "system/$LAUNCHD_LABEL" >/dev/null 2>&1 ||
      fail "The agent daemon is not loaded; check /var/log/beszel-agent.err"
  fi
fi

printf '\n\033[32mBeszel Agent (Rust) has been installed successfully! It is now running on port %s.\033[0m\n' "$PORT"
