#!/usr/bin/env bash
set -euo pipefail

REPO="Human-Money-Project/human-money-postbox"
VERSION="latest"
LOCAL_BINARY=""
LOCAL_SHA256=""
SERVICE_SRC=""
ADMIN_PUBKEY=""
ROOT_PREFIX=""
NON_INTERACTIVE=0
UPDATE_ONLY=0
WITH_CADDY=0
SKIP_SYSTEMD=0

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]
  --version <vX.Y.Z>    Release tag to download (default: latest)
  --repo <owner/repo>   GitHub repository (default: Human-Money-Project/human-money-postbox)
  --binary <path>       Install from local human-money-postbox binary
  --sha256 <path>       Optional SHA256SUMS file for --binary verification
  --service-file <path> Optional path to human-money-postbox.service
  --admin-pubkey <hex>  Optional 64-hex admin pubkey (enables hybrid mode; default: public mode)
  --root <dir>          Install under custom root directory (for isolated tests)
  --non-interactive     Skip interactive domain / admin password / Caddy prompts
  --update              Update binary only (never touches config.toml or DB)
  --with-caddy          Automatically install Caddy + Let's Encrypt if ports 80/443 are free
  --skip-systemd        Skip user creation, systemctl, and live HTTP check
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:?Missing value for --version}"; shift 2 ;;
    --repo) REPO="${2:?Missing value for --repo}"; shift 2 ;;
    --binary) LOCAL_BINARY="${2:?Missing value for --binary}"; shift 2 ;;
    --sha256) LOCAL_SHA256="${2:?Missing value for --sha256}"; shift 2 ;;
    --service-file) SERVICE_SRC="${2:?Missing value for --service-file}"; shift 2 ;;
    --admin-pubkey) ADMIN_PUBKEY="${2:?Missing value for --admin-pubkey}"; shift 2 ;;
    --root) ROOT_PREFIX="${2:?Missing value for --root}"; SKIP_SYSTEMD=1; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --update) UPDATE_ONLY=1; shift ;;
    --with-caddy) WITH_CADDY=1; shift ;;
    --skip-systemd) SKIP_SYSTEMD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

ROOT_PREFIX="${ROOT_PREFIX%/}"
ETC_DIR="${ROOT_PREFIX}/etc/human-money-postbox"
CONF_FILE="${ETC_DIR}/config.toml"
DATA_DIR="${ROOT_PREFIX}/var/lib/human-money-postbox/data"
BIN_DEST="${ROOT_PREFIX}/usr/local/bin/human-money-postbox"
SERVICE_DEST="${ROOT_PREFIX}/etc/systemd/system/human-money-postbox.service"
CADDY_FILE="${ROOT_PREFIX}/etc/caddy/Caddyfile"

if [[ -z "$ROOT_PREFIX" && "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash install.sh)." >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "Unsupported CPU architecture: $(uname -m)" >&2; exit 1 ;;
esac

ASSET_NAME="human-money-postbox-linux-${ARCH}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

set_toml_string_key() {
  local file="$1" key="$2" val="$3" tmp
  tmp="$(mktemp)"
  HUMOCO_KEY="$key" HUMOCO_VAL="$val" awk '
    BEGIN { key = ENVIRON["HUMOCO_KEY"]; val = ENVIRON["HUMOCO_VAL"]; done = 0 }
    $0 ~ "^[[:space:]]*" key "[[:space:]]*=" && !done {
      gsub(/\\/, "\\\\", val)
      gsub(/"/, "\\\"", val)
      print key " = \"" val "\""
      done = 1
      next
    }
    { print }
  ' "$file" > "$tmp"
  mv "$tmp" "$file"
}

get_toml_string_key() {
  local file="$1" key="$2"
  sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" "$file" | head -n 1
}

set_toml_raw_key() {
  local file="$1" key="$2" val="$3" tmp
  tmp="$(mktemp)"
  HUMOCO_KEY="$key" HUMOCO_VAL="$val" awk '
    BEGIN { key = ENVIRON["HUMOCO_KEY"]; val = ENVIRON["HUMOCO_VAL"]; done = 0 }
    $0 ~ "^[[:space:]]*" key "[[:space:]]*=" && !done {
      print key " = " val
      done = 1
      next
    }
    { print }
  ' "$file" > "$tmp"
  mv "$tmp" "$file"
}

verify_sha256_or_die() {
  local sums_file="$1" bin_path="$2" match_name="$3"
  local expected actual
  expected="$(awk -v name="$match_name" '$2 == name || $2 == ("./" name) { print $1; exit }' "$sums_file")"
  if [[ -z "$expected" ]]; then
    local line_count
    line_count="$(awk 'NF { c++ } END { print c + 0 }' "$sums_file")"
    if [[ "$line_count" -eq 1 ]]; then
      expected="$(awk 'NF { print $1; exit }' "$sums_file")"
    fi
  fi
  if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "ERROR: Invalid or missing SHA-256 entry in $sums_file" >&2
    exit 1
  fi
  actual="$(sha256sum "$bin_path" | awk '{print $1}')"
  if [[ "${actual,,}" != "${expected,,}" ]]; then
    echo "ERROR: SHA-256 checksum mismatch for $bin_path!" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    exit 1
  fi
}

STAGE_BIN="${TMP_DIR}/${ASSET_NAME}"
if [[ -n "$LOCAL_BINARY" ]]; then
  if [[ ! -f "$LOCAL_BINARY" ]]; then
    echo "ERROR: Local binary not found: $LOCAL_BINARY" >&2
    exit 1
  fi
  cp "$LOCAL_BINARY" "$STAGE_BIN"
  if [[ -n "$LOCAL_SHA256" ]]; then
    verify_sha256_or_die "$LOCAL_SHA256" "$STAGE_BIN" "$(basename "$LOCAL_BINARY")"
  elif [[ -f "$(dirname "$LOCAL_BINARY")/SHA256SUMS" ]]; then
    verify_sha256_or_die "$(dirname "$LOCAL_BINARY")/SHA256SUMS" "$STAGE_BIN" "$(basename "$LOCAL_BINARY")"
  fi
else
  if [[ "$VERSION" == "latest" ]]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  echo "Downloading ${ASSET_NAME} and SHA256SUMS from ${BASE_URL}..."
  curl -fsSL "${BASE_URL}/${ASSET_NAME}" -o "$STAGE_BIN"
  curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
  verify_sha256_or_die "${TMP_DIR}/SHA256SUMS" "$STAGE_BIN" "$ASSET_NAME"
fi

chmod 0755 "$STAGE_BIN"
mkdir -p "$(dirname "$BIN_DEST")"
cp "$STAGE_BIN" "${BIN_DEST}.tmp"
chmod 0755 "${BIN_DEST}.tmp"
mv -f "${BIN_DEST}.tmp" "$BIN_DEST"
echo "Installed binary to ${BIN_DEST}"

if [[ "$UPDATE_ONLY" -eq 1 ]]; then
  if [[ "$SKIP_SYSTEMD" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl restart human-money-postbox
    echo "Restarted human-money-postbox systemd service (config.toml and DB untouched)."
  fi
  exit 0
fi

if [[ "$SKIP_SYSTEMD" -eq 0 ]] && ! id -u humoco-postbox >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/human-money-postbox --shell /usr/sbin/nologin humoco-postbox
fi

mkdir -p "$ETC_DIR" "$DATA_DIR" "$(dirname "$SERVICE_DEST")"
chmod 0755 "$ETC_DIR"
chmod 0700 "$DATA_DIR"
if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
  chown -R humoco-postbox:humoco-postbox "${ROOT_PREFIX}/var/lib/human-money-postbox"
fi

if [[ -f "$CONF_FILE" ]]; then
  echo "Keeping existing ${CONF_FILE}"
elif [[ -f "./config.toml" ]]; then
  cp "./config.toml" "$CONF_FILE"
  echo "Copied ./config.toml -> ${CONF_FILE}"
else
  if [[ -z "$ADMIN_PUBKEY" && "$NON_INTERACTIVE" -eq 0 ]]; then
    read -r -p "Optional 64-hex admin pubkey for friends/hybrid mode (leave empty for public-only mode): " INPUT_ADMIN_PK || true
    INPUT_ADMIN_PK="${INPUT_ADMIN_PK//[[:space:]]/}"
    if [[ -n "$INPUT_ADMIN_PK" ]]; then
      ADMIN_PUBKEY="$INPUT_ADMIN_PK"
    fi
  fi
  if [[ -n "$ADMIN_PUBKEY" ]]; then
    if [[ ! "$ADMIN_PUBKEY" =~ ^[0-9a-fA-F]{64}$ ]]; then
      echo "ERROR: --admin-pubkey must be 64 hexadecimal characters" >&2
      exit 1
    fi
    "$BIN_DEST" generate-config --mode hybrid --admin-pubkey "${ADMIN_PUBKEY,,}" > "$CONF_FILE"
    echo "Generated hybrid config at ${CONF_FILE}"
  else
    "$BIN_DEST" generate-config --mode public > "$CONF_FILE"
    echo "Generated public-mode config at ${CONF_FILE}"
  fi
  set_toml_string_key "$CONF_FILE" "db_path" "${DATA_DIR}/postbox.redb"
fi

if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
  CURRENT_URL="$(get_toml_string_key "$CONF_FILE" "public_base_url")"
  if [[ -z "$CURRENT_URL" || "$CURRENT_URL" == "https://sync.example.org" ]]; then
    read -r -p "Enter your sync domain (e.g. sync.yourdomain.org, leave empty to keep ${CURRENT_URL}): " INPUT_DOMAIN || true
    INPUT_DOMAIN="${INPUT_DOMAIN#https://}"
    INPUT_DOMAIN="${INPUT_DOMAIN#http://}"
    INPUT_DOMAIN="${INPUT_DOMAIN%%/*}"
    if [[ -n "$INPUT_DOMAIN" ]]; then
      set_toml_string_key "$CONF_FILE" "public_base_url" "https://${INPUT_DOMAIN}"
    fi
  fi

  CURRENT_HASH="$(get_toml_string_key "$CONF_FILE" "admin_token_hash")"
  if [[ -z "$CURRENT_HASH" ]]; then
    read -r -s -p "Set operator password for /admin panel (leave empty to skip): " ADMIN_PW || true
    echo
    if [[ -n "$ADMIN_PW" ]]; then
      TOKEN_HASH="$("$BIN_DEST" hash-token --token "$ADMIN_PW")"
      set_toml_string_key "$CONF_FILE" "admin_token_hash" "$TOKEN_HASH"
      echo "Configured security.admin_token_hash."
    fi
  fi
fi

chmod 0600 "$CONF_FILE"
if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
  chown humoco-postbox:humoco-postbox "$CONF_FILE"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "$SERVICE_SRC" && -f "$SERVICE_SRC" ]]; then
  cp "$SERVICE_SRC" "$SERVICE_DEST"
elif [[ -f "./human-money-postbox.service" ]]; then
  cp "./human-money-postbox.service" "$SERVICE_DEST"
elif [[ -f "${SCRIPT_DIR}/../docker/human-money-postbox.service" ]]; then
  cp "${SCRIPT_DIR}/../docker/human-money-postbox.service" "$SERVICE_DEST"
else
  cat > "$SERVICE_DEST" <<'EOF'
[Unit]
Description=Human Money Postbox Server (Rust)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=humoco-postbox
Group=humoco-postbox
WorkingDirectory=/var/lib/human-money-postbox
ExecStart=/usr/local/bin/human-money-postbox serve --config /etc/human-money-postbox/config.toml
Restart=on-failure
RestartSec=3

# Hardening
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/human-money-postbox
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
LockPersonality=true
CapabilityBoundingSet=
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
EOF
fi
chmod 0644 "$SERVICE_DEST"

if [[ "$SKIP_SYSTEMD" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now human-money-postbox
  sleep 1
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS "http://127.0.0.1:8080/health" >/dev/null 2>&1; then
      echo "Healthcheck passed: http://127.0.0.1:8080/health"
    else
      echo "WARNING: /health check did not succeed yet; check: systemctl status human-money-postbox" >&2
    fi
    INFO_JSON="$(curl -fsS "http://127.0.0.1:8080/sync?info" 2>/dev/null || true)"
    if [[ -n "$INFO_JSON" ]]; then
      if printf '%s' "$INFO_JSON" | grep -q '"all_passed":true'; then
        echo "Info & lock selftest passed: http://127.0.0.1:8080/sync?info"
      else
        echo "WARNING: lock selftest did not report all_passed=true" >&2
      fi
      DROP_PUB="$(printf '%s' "$INFO_JSON" | sed -n 's/.*"drop_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
      LOCK_PUB="$(printf '%s' "$INFO_JSON" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
      [[ -n "$DROP_PUB" ]] && echo "  drop_pub: ${DROP_PUB}"
      [[ -n "$LOCK_PUB" ]] && echo "  lock_pub: ${LOCK_PUB}"
    else
      echo "Service started; check status via: systemctl status human-money-postbox"
    fi
  else
    echo "Service started; check status via: systemctl status human-money-postbox"
  fi
fi

FINAL_URL="$(get_toml_string_key "$CONF_FILE" "public_base_url")"
DOMAIN="${FINAL_URL#https://}"
DOMAIN="${DOMAIN#http://}"
DOMAIN="${DOMAIN%%/*}"
DOMAIN="${DOMAIN%%:*}"

ports_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | grep -Eq ':(80|443)[[:space:]]'
  elif command -v lsof >/dev/null 2>&1; then
    lsof -i :80 -i :443 >/dev/null 2>&1
  else
    return 1
  fi
}

is_public_domain() {
  local d="$1"
  [[ -n "$d" && "$d" != "sync.example.org" && "$d" != "localhost" ]] && [[ ! "$d" =~ ^[0-9.]+$ ]] && [[ "$d" != *:* ]]
}

if ports_busy; then
  echo
  echo "Ports 80/443 are already in use — keeping your existing web server untouched."
  echo "Add this reverse-proxy block for automatic HTTPS:"
  echo "  ${DOMAIN:-sync.yourdomain.org} {"
  echo '      header Strict-Transport-Security "max-age=31536000"'
  echo "      reverse_proxy 127.0.0.1:8080"
  echo "  }"
elif is_public_domain "$DOMAIN"; then
  DO_CADDY=0
  if [[ "$WITH_CADDY" -eq 1 ]]; then
    DO_CADDY=1
  elif [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    read -r -p "Ports 80/443 are free. Install official Caddy + Let's Encrypt HTTPS for ${DOMAIN}? [y/N] " REPLY || true
    if [[ "$REPLY" =~ ^[yYjJ]$ ]]; then
      DO_CADDY=1
    fi
  fi

  if [[ "$DO_CADDY" -eq 1 && "$SKIP_SYSTEMD" -eq 0 ]]; then
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
      NEED_80=0
      NEED_443=0
      ufw status 2>/dev/null | grep -Eq '^80(/tcp)?[[:space:]]+ALLOW' || NEED_80=1
      ufw status 2>/dev/null | grep -Eq '^443(/tcp)?[[:space:]]+ALLOW' || NEED_443=1
      if [[ "$NEED_80" -eq 1 || "$NEED_443" -eq 1 ]]; then
        OPEN_UFW=0
        if [[ "$WITH_CADDY" -eq 1 || "$NON_INTERACTIVE" -eq 1 ]]; then
          OPEN_UFW=1
        else
          read -r -p "UFW firewall is active and ports 80/443 appear closed. Allow 80/tcp and 443/tcp for Let's Encrypt HTTPS? [Y/n] " UFW_REPLY || true
          if [[ -z "$UFW_REPLY" || "$UFW_REPLY" =~ ^[yYjJ]$ ]]; then
            OPEN_UFW=1
          fi
        fi
        if [[ "$OPEN_UFW" -eq 1 ]]; then
          [[ "$NEED_80" -eq 1 ]] && ufw allow 80/tcp
          [[ "$NEED_443" -eq 1 ]] && ufw allow 443/tcp
          echo "Opened UFW rules for 80/tcp and 443/tcp."
        else
          echo "WARNING: UFW is active without 80/tcp and 443/tcp open — Let's Encrypt HTTPS may fail!" >&2
        fi
      fi
    fi
    set_toml_raw_key "$CONF_FILE" "trusted_proxy_hops" "1"
    systemctl restart human-money-postbox || true
    apt-get update
    apt-get install -y --no-install-recommends debian-keyring debian-archive-keyring apt-transport-https curl gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update
    apt-get install -y caddy
    mkdir -p "$(dirname "$CADDY_FILE")"
    printf '%s {\n    header Strict-Transport-Security "max-age=31536000"\n    reverse_proxy 127.0.0.1:8080\n}\n' "$DOMAIN" > "$CADDY_FILE"
    systemctl enable --now caddy
    systemctl reload caddy || systemctl restart caddy
    echo "Caddy + Let's Encrypt HTTPS configured for https://${DOMAIN}"
  else
    echo
    echo "Caddy HTTPS example (4 lines in /etc/caddy/Caddyfile):"
    echo "  ${DOMAIN} {"
    echo '      header Strict-Transport-Security "max-age=31536000"'
    echo "      reverse_proxy 127.0.0.1:8080"
    echo "  }"
  fi
fi
