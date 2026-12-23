#!/usr/bin/env bash
set -euo pipefail

# Human Money Postbox Server (Rust) — Interactive Multi-Distro Installer
# Works both via `sudo bash install.sh` and piped via `curl -fsSL ... | sudo bash`.

REPO="Human-Money-Project/human-money-postbox"
BRANCH="dev"
VERSION="latest"
MODE=""
LOCAL_BINARY=""
LOCAL_SHA256=""
SERVICE_SRC=""
ADMIN_PUBKEY=""
ROOT_PREFIX=""
NON_INTERACTIVE=0
UPDATE_ONLY=0
WITH_CADDY=0
SKIP_SYSTEMD=0
FROM_SOURCE=0

# --- Pure helpers (sourceable with HUMOCO_INSTALL_LIB_ONLY=1 for tests) ---

detect_sha256_cmd() {
  if command -v sha256sum >/dev/null 2>&1; then
    echo "sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    echo "shasum -a 256"
  else
    echo ""
  fi
}

has_control_chars() {
  local s="$1"
  [[ "$s" == *$'\r'* || "$s" == *$'\n'* ]]
}

normalize_domain() {
  local raw="$1"
  raw="${raw#"${raw%%[![:space:]]*}"}"
  raw="${raw%"${raw##*[![:space:]]}"}"
  raw="${raw,,}"
  raw="${raw#https://}"
  raw="${raw#http://}"
  raw="${raw%%/*}"
  raw="${raw%%:*}"
  echo "$raw"
}

is_public_domain() {
  local d="$1"
  [[ -n "$d" && "$d" != "sync.example.org" && "$d" != "localhost" ]] \
    && [[ ! "$d" =~ ^[0-9.]+$ ]] \
    && [[ "$d" != *:* ]] \
    && [[ "$d" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]
}

infer_smtp_tls_mode() {
  local host="$1" port="$2"
  local h="${host,,}"
  if [[ "$port" == "465" ]]; then
    echo "tls"
  elif [[ "$port" == "25" && ( "$h" == "127.0.0.1" || "$h" == "localhost" || "$h" == "::1" ) ]]; then
    echo "plain"
  else
    echo "starttls"
  fi
}

generate_random_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 36 | tr -d '/+=\n' | cut -c1-24
  else
    local pw="" chunk=""
    while [[ "${#pw}" -lt 24 ]]; do
      chunk="$(dd if=/dev/urandom bs=64 count=1 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' || true)"
      pw="${pw}${chunk}"
    done
    printf '%s\n' "${pw:0:24}"
  fi
}

# Updates key = value strictly inside [section] (supports multiline [...] arrays).
# Fails loudly if key is missing.
set_toml_key_in_section() {
  local file="$1" section="$2" key="$3" val="$4" mode="${5:-string}" tmp
  if has_control_chars "$val"; then
    echo "ERROR: Value for [${section}].${key} must not contain CR/LF control characters." >&2
    return 1
  fi
  tmp="$(mktemp)"
  if ! HUMOCO_SEC="$section" HUMOCO_KEY="$key" HUMOCO_VAL="$val" HUMOCO_MODE="$mode" awk '
    BEGIN {
      target_sec = ENVIRON["HUMOCO_SEC"]
      target_key = ENVIRON["HUMOCO_KEY"]
      raw_val = ENVIRON["HUMOCO_VAL"]
      mode = ENVIRON["HUMOCO_MODE"]
      in_sec = 0
      found = 0
      skip_array = 0
    }
    skip_array {
      if ($0 ~ /\]/) {
        skip_array = 0
      }
      next
    }
    /^[[:space:]]*\[[^]]+\][[:space:]]*(#.*)?$/ {
      line = $0
      sub(/^[[:space:]]*\[[[:space:]]*/, "", line)
      sub(/[[:space:]]*\][[:space:]]*(#.*)?$/, "", line)
      in_sec = (line == target_sec)
      print
      next
    }
    in_sec && !found {
      pat = "^[[:space:]]*" target_key "[[:space:]]*="
      if ($0 ~ pat) {
        rhs = $0
        sub(/^[^=]*=[[:space:]]*/, "", rhs)
        if (rhs ~ /^\[/ && rhs !~ /\]/) {
          skip_array = 1
        }
        if (mode == "string") {
          esc = raw_val
          gsub(/\\/, "&&", esc)
          gsub(/"/, "\\\"", esc)
          print target_key " = \"" esc "\""
        } else {
          print target_key " = " raw_val
        }
        found = 1
        next
      }
    }
    { print }
    END {
      if (!found) {
        exit 42
      }
    }
  ' "$file" > "$tmp"; then
    rm -f "$tmp"
    echo "ERROR: Key '${key}' not found in section [${section}] of ${file}" >&2
    return 1
  fi
  mv "$tmp" "$file"
}

get_toml_key_in_section() {
  local file="$1" section="$2" key="$3"
  HUMOCO_SEC="$section" HUMOCO_KEY="$key" awk '
    BEGIN {
      target_sec = ENVIRON["HUMOCO_SEC"]
      target_key = ENVIRON["HUMOCO_KEY"]
      in_sec = 0
    }
    /^[[:space:]]*\[[^]]+\][[:space:]]*(#.*)?$/ {
      line = $0
      sub(/^[[:space:]]*\[[[:space:]]*/, "", line)
      sub(/[[:space:]]*\][[:space:]]*(#.*)?$/, "", line)
      in_sec = (line == target_sec)
      next
    }
    in_sec {
      pat = "^[[:space:]]*" target_key "[[:space:]]*="
      if ($0 ~ pat) {
        val = $0
        sub(/^[^=]*=[[:space:]]*/, "", val)
        if (substr(val, 1, 1) == "\"") {
          out = ""
          i = 2
          n = length(val)
          while (i <= n) {
            c = substr(val, i, 1)
            if (c == "\\" && i < n) {
              nx = substr(val, i + 1, 1)
              if (nx == "\"" || nx == "\\") {
                out = out nx
                i += 2
                continue
              }
            }
            if (c == "\"") {
              break
            }
            out = out c
            i++
          }
          print out
        } else {
          sub(/[[:space:]]*#.*$/, "", val)
          sub(/[[:space:]]+$/, "", val)
          print val
        }
        exit
      }
    }
  ' "$file"
}

verify_sha256_or_die() {
  local sums_file="$1" bin_path="$2" match_name="$3"
  local expected actual sha_cmd
  sha_cmd="$(detect_sha256_cmd)"
  if [[ -z "$sha_cmd" ]]; then
    echo "ERROR: Neither sha256sum nor shasum is installed." >&2
    return 1
  fi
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
    return 1
  fi
  # shellcheck disable=SC2086
  actual="$($sha_cmd "$bin_path" | awk '{print $1}')"
  if [[ "${actual,,}" != "${expected,,}" ]]; then
    echo "ERROR: SHA-256 checksum mismatch for $bin_path!" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    return 1
  fi
}

if [[ "${HUMOCO_INSTALL_LIB_ONLY:-0}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi

# --- CLI argument parsing ---

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]
  --mode <native|docker>  Install mode (default: interactive prompt if Docker is available, else native)
  --version <vX.Y.Z>      Release tag to download (default: latest)
  --repo <owner/repo>     GitHub repository (default: Human-Money-Project/human-money-postbox)
  --branch <ref>          Git branch/tag for helper scripts & --from-source (default: dev)
  --from-source           Build native binary locally from GitHub source (requires git + cargo)
  --binary <path>         Install from local human-money-postbox binary
  --sha256 <path>         Optional SHA256SUMS file for --binary verification
  --service-file <path>   Optional path to human-money-postbox.service
  --admin-pubkey <hex>    Optional 64-hex admin pubkey (enables hybrid mode; default: public mode)
  --root <dir>            Install under custom root directory (for isolated tests)
  --non-interactive       Skip all interactive prompts (use defaults / flags)
  --update                Update binary or Docker image only (never touches config.toml or DB)
  --with-caddy            Automatically install Caddy + Let's Encrypt if ports 80/443 are free
  --skip-systemd          Skip user creation, systemctl, docker up, and live HTTP checks
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:?Missing value for --mode}"; shift 2 ;;
    --version) VERSION="${2:?Missing value for --version}"; shift 2 ;;
    --repo) REPO="${2:?Missing value for --repo}"; shift 2 ;;
    --branch) BRANCH="${2:?Missing value for --branch}"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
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

if [[ -n "$MODE" && "$MODE" != "native" && "$MODE" != "docker" ]]; then
  echo "ERROR: --mode must be 'native' or 'docker' (got '${MODE}')." >&2
  exit 1
fi

ROOT_PREFIX="${ROOT_PREFIX%/}"
ETC_DIR="${ROOT_PREFIX}/etc/human-money-postbox"
DATA_DIR="${ROOT_PREFIX}/var/lib/human-money-postbox/data"
BIN_DEST="${ROOT_PREFIX}/usr/local/bin/human-money-postbox"
UPDATER_DEST="${ROOT_PREFIX}/usr/local/sbin/human-money-postbox-update"
SERVICE_DEST="${ROOT_PREFIX}/etc/systemd/system/human-money-postbox.service"
CADDY_FILE="${ROOT_PREFIX}/etc/caddy/Caddyfile"
DOCKER_DIR="${ROOT_PREFIX}/opt/human-money-postbox"
KEY_DEST="${ROOT_PREFIX}/root/humoco-postbox-admin.key"

if [[ -z "$ROOT_PREFIX" && "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash install.sh)." >&2
  exit 1
fi

# Detect interactive /dev/tty so `curl ... | sudo bash` still prompts cleanly
HAS_TTY=0
if [[ -r /dev/tty ]] && (: </dev/tty) 2>/dev/null; then
  HAS_TTY=1
fi
if [[ "$HAS_TTY" -eq 0 && "$NON_INTERACTIVE" -eq 0 ]]; then
  echo "No interactive TTY detected — continuing in --non-interactive mode."
  NON_INTERACTIVE=1
fi

prompt_line() {
  local __var="$1" __prompt="$2" __default="${3:-}" __ans=""
  if [[ -n "$__default" ]]; then
    read -r -p "${__prompt} [${__default}]: " __ans </dev/tty || true
  else
    read -r -p "${__prompt}: " __ans </dev/tty || true
  fi
  if [[ -z "$__ans" ]]; then
    __ans="$__default"
  fi
  printf -v "$__var" '%s' "$__ans"
}

prompt_secret() {
  local __var="$1" __prompt="$2" __ans=""
  IFS= read -r -s -p "${__prompt}: " __ans </dev/tty || true
  echo >/dev/tty
  printf -v "$__var" '%s' "$__ans"
}

prompt_yn() {
  local __prompt="$1" __default="${2:-N}" __ans="" __hint="[y/N]"
  if [[ "$__default" == "Y" || "$__default" == "y" ]]; then
    __hint="[Y/n]"
  fi
  read -r -p "${__prompt} ${__hint}: " __ans </dev/tty || true
  if [[ -z "$__ans" ]]; then
    __ans="$__default"
  fi
  [[ "$__ans" =~ ^[yYjJ]$ ]]
}

# --- Environment & distro detection ---

case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "ERROR: Unsupported CPU architecture: $(uname -m)" >&2; exit 1 ;;
esac

OS_ID="unknown"
OS_LIKE=""
if [[ -r /etc/os-release ]]; then
  # Read in subshells so os-release keys (e.g. VERSION) cannot overwrite installer globals.
  # shellcheck disable=SC1091
  OS_ID="$(. /etc/os-release && printf '%s' "${ID:-unknown}")"
  # shellcheck disable=SC1091
  OS_LIKE="$(. /etc/os-release && printf '%s' "${ID_LIKE:-}")"
fi

PKG_MGR="none"
if command -v apt-get >/dev/null 2>&1; then
  PKG_MGR="apt"
elif command -v dnf >/dev/null 2>&1; then
  PKG_MGR="dnf"
elif command -v yum >/dev/null 2>&1; then
  PKG_MGR="yum"
elif command -v pacman >/dev/null 2>&1; then
  PKG_MGR="pacman"
elif command -v zypper >/dev/null 2>&1; then
  PKG_MGR="zypper"
elif command -v apk >/dev/null 2>&1; then
  PKG_MGR="apk"
fi

DOCKER_AVAILABLE=0
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  DOCKER_AVAILABLE=1
fi

for req in curl awk; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: Required command '${req}' not found. Please install it first." >&2
    exit 1
  fi
done
if [[ -z "$(detect_sha256_cmd)" ]]; then
  echo "ERROR: Neither sha256sum nor shasum is installed." >&2
  exit 1
fi

ASSET_NAME="human-money-postbox-linux-${ARCH}"
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# --- System / network / distro helpers ---

ports_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | grep -Eq ':(80|443)[[:space:]]'
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:80 -iTCP:443 -sTCP:LISTEN >/dev/null 2>&1
  else
    return 1
  fi
}

print_proxy_snippets() {
  local dom="${1:-sync.yourdomain.org}"
  echo
  echo "Caddy reverse-proxy snippet:"
  echo "  ${dom} {"
  echo '      header Strict-Transport-Security "max-age=31536000"'
  echo "      reverse_proxy 127.0.0.1:8080"
  echo "  }"
  echo
  echo "Nginx reverse-proxy snippet (inside your HTTPS server {} block):"
  echo "  add_header Strict-Transport-Security \"max-age=31536000\" always;"
  echo "  location / {"
  echo "      proxy_pass http://127.0.0.1:8080;"
  echo "      proxy_set_header Host \$host;"
  echo "      proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;"
  echo "      proxy_set_header X-Forwarded-Proto \$scheme;"
  echo "  }"
}

ensure_firewall_http_https() {
  local auto_open="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
    local need_80=0 need_443=0
    ufw status 2>/dev/null | grep -Eq '^80(/tcp)?[[:space:]]+ALLOW' || need_80=1
    ufw status 2>/dev/null | grep -Eq '^443(/tcp)?[[:space:]]+ALLOW' || need_443=1
    if [[ "$need_80" -eq 1 || "$need_443" -eq 1 ]]; then
      local open_it=0
      if [[ "$auto_open" -eq 1 || "$NON_INTERACTIVE" -eq 1 ]]; then
        open_it=1
      elif prompt_yn "UFW is active and ports 80/443 appear closed. Allow 80/tcp and 443/tcp for Let's Encrypt HTTPS?" "Y"; then
        open_it=1
      fi
      if [[ "$open_it" -eq 1 ]]; then
        [[ "$need_80" -eq 1 ]] && ufw allow 80/tcp
        [[ "$need_443" -eq 1 ]] && ufw allow 443/tcp
        echo "Opened UFW rules for 80/tcp and 443/tcp."
      else
        echo "WARNING: UFW is active without 80/tcp and 443/tcp open — Let's Encrypt HTTPS may fail!" >&2
      fi
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    local open_fw=0
    if ! firewall-cmd --query-service=http >/dev/null 2>&1 || ! firewall-cmd --query-service=https >/dev/null 2>&1; then
      if [[ "$auto_open" -eq 1 || "$NON_INTERACTIVE" -eq 1 ]]; then
        open_fw=1
      elif prompt_yn "firewalld is active. Allow http and https services for Let's Encrypt HTTPS?" "Y"; then
        open_fw=1
      fi
      if [[ "$open_fw" -eq 1 ]]; then
        firewall-cmd --permanent --add-service=http --add-service=https
        firewall-cmd --reload
        echo "Opened firewalld services http and https."
      else
        echo "WARNING: firewalld is active without http/https open — Let's Encrypt HTTPS may fail!" >&2
      fi
    fi
  fi
}

apply_selinux_proxy_bool() {
  if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null || true)" == "Enforcing" ]]; then
    if command -v setsebool >/dev/null 2>&1; then
      setsebool -P httpd_can_network_connect 1 || true
      echo "Enabled SELinux boolean httpd_can_network_connect for reverse proxy."
    fi
  fi
}

install_caddy_multi_distro() {
  case "$PKG_MGR" in
    apt)
      apt-get update
      apt-get install -y --no-install-recommends debian-keyring debian-archive-keyring apt-transport-https curl gpg
      curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
      curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
      apt-get update
      apt-get install -y caddy
      ;;
    dnf)
      if ! dnf install -y caddy; then
        dnf install -y 'dnf-command(copr)'
        dnf copr enable -y @caddy/caddy
        dnf install -y caddy
      fi
      ;;
    pacman)
      pacman -Sy --noconfirm caddy
      ;;
    zypper)
      zypper --non-interactive install caddy
      ;;
    *)
      return 1
      ;;
  esac
}

build_binary_from_source() {
  local dest="$1"
  if ! command -v git >/dev/null 2>&1 || ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: Building from source requires both 'git' and 'cargo' (Rust toolchain >= 1.94)." >&2
    echo "Install Rust from https://rustup.rs and re-run with --from-source." >&2
    return 1
  fi
  local src_dir="${TMP_DIR}/src"
  mkdir -p "$src_dir"
  echo "Cloning humoco-proto and human-money-postbox (branch: ${BRANCH})..."
  git clone --depth 1 --branch "$BRANCH" "https://github.com/Human-Money-Project/humoco-proto.git" "${src_dir}/humoco-proto" \
    || git clone --depth 1 "https://github.com/Human-Money-Project/humoco-proto.git" "${src_dir}/humoco-proto"
  git clone --depth 1 --branch "$BRANCH" "https://github.com/${REPO}.git" "${src_dir}/human-money-postbox"
  echo "Compiling release binary (this may take ~3–6 minutes and ~2 GB RAM)..."
  (
    cd "${src_dir}/human-money-postbox/rust"
    cargo build --release --locked
  )
  cp "${src_dir}/human-money-postbox/rust/target/release/human-money-postbox" "$dest"
}

acquire_native_binary() {
  local dest="$1"
  if [[ -n "$LOCAL_BINARY" ]]; then
    if [[ ! -f "$LOCAL_BINARY" ]]; then
      echo "ERROR: Local binary not found: $LOCAL_BINARY" >&2
      exit 1
    fi
    cp "$LOCAL_BINARY" "$dest"
    if [[ -n "$LOCAL_SHA256" ]]; then
      verify_sha256_or_die "$LOCAL_SHA256" "$dest" "$(basename "$LOCAL_BINARY")"
    elif [[ -f "$(dirname "$LOCAL_BINARY")/SHA256SUMS" ]]; then
      verify_sha256_or_die "$(dirname "$LOCAL_BINARY")/SHA256SUMS" "$dest" "$(basename "$LOCAL_BINARY")"
    fi
    chmod 0755 "$dest"
    return 0
  fi

  if [[ "$FROM_SOURCE" -eq 1 ]]; then
    build_binary_from_source "$dest"
    chmod 0755 "$dest"
    return 0
  fi

  local base_url
  if [[ "$VERSION" == "latest" ]]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  echo "Downloading ${ASSET_NAME} and SHA256SUMS from ${base_url}..."
  if curl -fsSL "${base_url}/${ASSET_NAME}" -o "$dest" \
    && curl -fsSL "${base_url}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"; then
    verify_sha256_or_die "${TMP_DIR}/SHA256SUMS" "$dest" "$ASSET_NAME"
    chmod 0755 "$dest"
    return 0
  fi

  echo "WARNING: Pre-built release binary not available at ${base_url}." >&2
  if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    if prompt_yn "Build human-money-postbox from GitHub source (${BRANCH}, requires git + cargo, ~2 GB RAM, ~5 min)?" "Y"; then
      build_binary_from_source "$dest"
      chmod 0755 "$dest"
      return 0
    fi
  fi
  echo "ERROR: Could not obtain release binary. Publish a GitHub release tag, pass --binary <path>, or re-run with --from-source." >&2
  exit 1
}

run_postbox_cli() {
  if [[ -n "$CLI_BIN" && -x "$CLI_BIN" ]]; then
    "$CLI_BIN" "$@"
  elif [[ "$MODE" == "docker" && "$DOCKER_AVAILABLE" -eq 1 ]]; then
    docker run --rm -i "$DOCKER_IMAGE" "$@"
  else
    echo "ERROR: No postbox binary or Docker image available to run: $*" >&2
    return 1
  fi
}

run_postbox_check_config() {
  local cfg_path="$1"
  if [[ -n "$CLI_BIN" && -x "$CLI_BIN" ]]; then
    "$CLI_BIN" check-config --config "$cfg_path"
  elif [[ "$MODE" == "docker" && "$DOCKER_AVAILABLE" -eq 1 ]]; then
    chmod 0600 "$cfg_path"
    if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
      chown 10001:10001 "$cfg_path"
    fi
    docker run --rm -v "${cfg_path}:/tmp/check-config.toml:ro" "$DOCKER_IMAGE" check-config --config /tmp/check-config.toml
  else
    echo "ERROR: No postbox binary or Docker image available to validate ${cfg_path}" >&2
    return 1
  fi
}

run_postbox_admin_keygen_to_host() {
  local key_dest="$1"
  if [[ -n "$CLI_BIN" && -x "$CLI_BIN" ]]; then
    "$CLI_BIN" admin-keygen --out-key "$key_dest"
  elif [[ "$MODE" == "docker" && "$DOCKER_AVAILABLE" -eq 1 ]]; then
    local out pk_hex sk_hex
    out="$(docker run --rm "$DOCKER_IMAGE" admin-keygen)"
    pk_hex="$(printf '%s\n' "$out" | sed -n 's/^admin_pubkey = "\([0-9a-fA-F]\{64\}\)".*/\1/p' | head -n 1)"
    sk_hex="$(printf '%s\n' "$out" | sed -n 's/^admin_secret_key = "\([0-9a-fA-F]\{64\}\)".*/\1/p' | head -n 1)"
    if [[ ! "$pk_hex" =~ ^[0-9a-fA-F]{64}$ || ! "$sk_hex" =~ ^[0-9a-fA-F]{64}$ ]]; then
      echo "ERROR: Failed to parse keypair from Docker admin-keygen output." >&2
      return 1
    fi
    (
      umask 077
      set -C
      printf '%s\n' "$sk_hex" > "$key_dest"
    )
    chmod 0600 "$key_dest"
    printf 'admin_pubkey = "%s"\n' "${pk_hex,,}"
  else
    echo "ERROR: No postbox binary or Docker image available to run admin-keygen" >&2
    return 1
  fi
}

create_system_user() {
  if id -u humoco-postbox >/dev/null 2>&1; then
    return 0
  fi
  local nologin_shell
  nologin_shell="$(command -v nologin || echo /sbin/nologin)"
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/human-money-postbox --shell "$nologin_shell" humoco-postbox
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -D -H -h /var/lib/human-money-postbox -s "$nologin_shell" humoco-postbox
  else
    echo "ERROR: Neither useradd nor adduser found." >&2
    exit 1
  fi
}

install_local_updater() {
  mkdir -p "$(dirname "$UPDATER_DEST")"
  cat > "$UPDATER_DEST" <<'EOF_UPDATER'
#!/usr/bin/env bash
# Verified local updater for human-money-postbox (native binary or Docker Compose).
# Verifies offline Ed25519 signature + SHA-256/Docker digest using the already-installed binary,
# runs check-config pre-flight BEFORE restart, and auto-rolls back ONLY the binary/compose file
# on failed health checks (never touches postbox.redb).
set -euo pipefail

MODE=""
BIN_DEST="${HUMOCO_POSTBOX_BIN:-/usr/local/bin/human-money-postbox}"
CONF_FILE="${HUMOCO_POSTBOX_CONFIG:-/etc/human-money-postbox/config.toml}"
DOCKER_DIR="${HUMOCO_POSTBOX_DOCKER_DIR:-/opt/human-money-postbox}"
MANIFEST_URLS="${HUMOCO_POSTBOX_MANIFEST_URLS:-https://github.com/Human-Money-Project/human-money-postbox/releases/latest/download/postbox-release-manifest.json https://manifest.menschlich-miteinander.org/postbox-release-manifest.json}"
ALLOW_SAME=0
SKIP_RESTART=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --config) CONF_FILE="${2:-}"; shift 2 ;;
    --docker-dir) DOCKER_DIR="${2:-}"; shift 2 ;;
    --manifest-url) MANIFEST_URLS="${2:-}"; shift 2 ;;
    --allow-same-version) ALLOW_SAME=1; shift ;;
    --skip-restart) SKIP_RESTART=1; shift ;;
    -h|--help)
      echo "Usage: human-money-postbox-update [--mode native|docker] [--config <path>] [--docker-dir <dir>] [--manifest-url <url>] [--allow-same-version] [--skip-restart]"
      exit 0
      ;;
    *) echo "ERROR: Unknown argument: $1" >&2; exit 1 ;;
  esac
done

TMP_DIR="$(mktemp -d)"
STAGE_BIN=""
cleanup() {
  [[ -n "$STAGE_BIN" && -e "$STAGE_BIN" ]] && rm -f "$STAGE_BIN"
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fetch_url() {
  local url="$1" out="$2"
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 15 "$url" -o "$out"
}

parse_kv() {
  local text="$1" key="$2"
  printf '%s\n' "$text" | awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }'
}

if [[ -z "$MODE" ]]; then
  if [[ -f "${DOCKER_DIR}/docker-compose.yml" && ! -x "$BIN_DEST" ]]; then
    MODE="docker"
  else
    MODE="native"
  fi
fi

VERIFY_EXTRA=()
[[ "$ALLOW_SAME" -eq 1 ]] && VERIFY_EXTRA+=(--allow-same-version)
[[ -n "${HUMOCO_POSTBOX_PUBKEY:-}" ]] && VERIFY_EXTRA+=(--pubkey "$HUMOCO_POSTBOX_PUBKEY")
[[ -n "${HUMOCO_POSTBOX_BACKUP_PUBKEY:-}" ]] && VERIFY_EXTRA+=(--backup-pubkey "$HUMOCO_POSTBOX_BACKUP_PUBKEY")

MANIFEST_FILE="${TMP_DIR}/postbox-release-manifest.json"
MANIFEST_VERIFIED=0
OUT=""

if [[ "$MODE" == "docker" ]]; then
  COMPOSE_FILE="${DOCKER_DIR}/docker-compose.yml"
  [[ -f "$COMPOSE_FILE" ]] || { echo "ERROR: ${COMPOSE_FILE} not found." >&2; exit 1; }
  CURRENT_IMAGE="$(awk '/^[[:space:]]*image:[[:space:]]*ghcr\.io\// { sub(/^[[:space:]]*image:[[:space:]]*/, ""); sub(/[[:space:]]*$/, ""); print; exit }' "$COMPOSE_FILE")"
  [[ -n "$CURRENT_IMAGE" ]] || { echo "ERROR: Could not detect ghcr.io image in ${COMPOSE_FILE}." >&2; exit 1; }

  for url in $MANIFEST_URLS; do
    if ! fetch_url "$url" "$MANIFEST_FILE" 2>/dev/null; then
      echo "WARNING: Failed to download manifest from ${url}; trying next URL..." >&2
      continue
    fi
    chmod 0644 "$MANIFEST_FILE"
    if OUT="$(docker run --rm -v "${MANIFEST_FILE}:/tmp/manifest.json:ro" "$CURRENT_IMAGE" verify-release --manifest /tmp/manifest.json --docker ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"})"; then
      MANIFEST_VERIFIED=1
      break
    fi
    echo "WARNING: Manifest verification failed for ${url}; trying next URL..." >&2
  done
  if [[ "$MANIFEST_VERIFIED" -ne 1 ]]; then
    echo "ERROR: Could not fetch and verify postbox-release-manifest.json from any configured URL." >&2
    exit 1
  fi

  STATUS="$(parse_kv "$OUT" "STATUS")"
  VER="$(parse_kv "$OUT" "VERSION")"
  IMG_DIGEST="$(parse_kv "$OUT" "DOCKER_IMAGE_DIGEST")"
  if [[ "$STATUS" == "up_to_date" ]]; then
    echo "Postbox Docker image is already up to date (v${VER})."
    exit 0
  fi
  [[ -n "$IMG_DIGEST" ]] || { echo "ERROR: Missing verified DOCKER_IMAGE_DIGEST." >&2; exit 1; }

  echo "Pulling verified Docker image ${IMG_DIGEST} (v${VER})..."
  docker pull "$IMG_DIGEST"
  docker run --rm -v "${DOCKER_DIR}/config.toml:/tmp/config.toml:ro" "$IMG_DIGEST" check-config --config /tmp/config.toml >/dev/null

  cp "$COMPOSE_FILE" "${COMPOSE_FILE}.prev"
  HUMOCO_IMG="$IMG_DIGEST" awk '
    BEGIN { img = ENVIRON["HUMOCO_IMG"]; done = 0 }
    /^[[:space:]]*image:[[:space:]]*ghcr\.io\// && !done {
      sub(/image:[[:space:]]*[^[:space:]]+/, "image: " img)
      done = 1
    }
    { print }
  ' "$COMPOSE_FILE" > "${COMPOSE_FILE}.new"
  mv -f "${COMPOSE_FILE}.new" "$COMPOSE_FILE"

  if [[ "$SKIP_RESTART" -eq 0 ]]; then
    docker compose -f "$COMPOSE_FILE" up -d
    HEALTHY=0
    for _ in $(seq 1 25); do
      C_STATE="$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' human-money-postbox 2>/dev/null || echo missing)"
      if [[ "$C_STATE" == "healthy" ]] || docker exec human-money-postbox curl -sf --max-time 2 http://127.0.0.1:8080/health >/dev/null 2>&1; then
        HEALTHY=1
        break
      fi
      [[ "$C_STATE" == "unhealthy" || "$C_STATE" == "exited" || "$C_STATE" == "dead" ]] && break
      sleep 2
    done
    if [[ "$HEALTHY" -ne 1 ]]; then
      echo "ERROR: Updated container failed healthcheck; rolling back docker-compose.yml (DB untouched)..." >&2
      mv -f "${COMPOSE_FILE}.prev" "$COMPOSE_FILE"
      docker compose -f "$COMPOSE_FILE" up -d || true
      exit 1
    fi
  fi
  rm -f "${COMPOSE_FILE}.prev"
  echo "Updated Postbox Docker deployment to v${VER} (${IMG_DIGEST})."
  exit 0
fi

# Native binary flow
[[ -x "$BIN_DEST" ]] || { echo "ERROR: Installed binary not found at ${BIN_DEST}." >&2; exit 1; }
[[ ! -L "$BIN_DEST" ]] || { echo "ERROR: Refusing to replace symlink at ${BIN_DEST}." >&2; exit 1; }

UNAME_ARCH="$(uname -m)"
case "$UNAME_ARCH" in
  x86_64|amd64) ARCH_KEY="linux-x86_64" ;;
  aarch64|arm64) ARCH_KEY="linux-aarch64" ;;
  *) echo "ERROR: Unsupported architecture: ${UNAME_ARCH}" >&2; exit 1 ;;
esac

for url in $MANIFEST_URLS; do
  if ! fetch_url "$url" "$MANIFEST_FILE" 2>/dev/null; then
    echo "WARNING: Failed to download manifest from ${url}; trying next URL..." >&2
    continue
  fi
  if OUT="$("$BIN_DEST" verify-release --manifest "$MANIFEST_FILE" --arch "$ARCH_KEY" ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"})"; then
    MANIFEST_VERIFIED=1
    break
  fi
  echo "WARNING: Manifest verification failed for ${url}; trying next URL..." >&2
done
if [[ "$MANIFEST_VERIFIED" -ne 1 ]]; then
  echo "ERROR: Could not fetch and verify postbox-release-manifest.json from any configured URL." >&2
  exit 1
fi

STATUS="$(parse_kv "$OUT" "STATUS")"
VER="$(parse_kv "$OUT" "VERSION")"
ASSET_URL="$(parse_kv "$OUT" "ASSET_URL")"
if [[ "$STATUS" == "up_to_date" ]]; then
  echo "Postbox is already up to date (v${VER})."
  exit 0
fi
[[ -n "$ASSET_URL" ]] || { echo "ERROR: Missing verified ASSET_URL." >&2; exit 1; }

STAGE_BIN="${BIN_DEST}.new.$$"
echo "Downloading verified Postbox v${VER} (${ARCH_KEY})..."
fetch_url "$ASSET_URL" "$STAGE_BIN"
"$BIN_DEST" verify-release --manifest "$MANIFEST_FILE" --arch "$ARCH_KEY" --file "$STAGE_BIN" ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"} >/dev/null
chmod 0755 "$STAGE_BIN"

HEALTH_BIND="$("$STAGE_BIN" check-config --print-bind --config "$CONF_FILE")"
cp -p "$BIN_DEST" "${BIN_DEST}.prev"
mv -f "$STAGE_BIN" "$BIN_DEST"
STAGE_BIN=""

if [[ "$SKIP_RESTART" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  if ! systemctl restart human-money-postbox; then
    echo "ERROR: systemctl restart failed; rolling back binary (DB untouched)..." >&2
    mv -f "${BIN_DEST}.prev" "$BIN_DEST"
    systemctl restart human-money-postbox || true
    exit 1
  fi
  HEALTHY=0
  for _ in $(seq 1 10); do
    if systemctl is-active --quiet human-money-postbox && curl -fsS --max-time 2 "http://${HEALTH_BIND}/health" >/dev/null 2>&1; then
      HEALTHY=1
      break
    fi
    sleep 1
  done
  if [[ "$HEALTHY" -ne 1 ]]; then
    echo "ERROR: /health check failed on http://${HEALTH_BIND}/health; rolling back binary (DB untouched)..." >&2
    mv -f "${BIN_DEST}.prev" "$BIN_DEST"
    systemctl restart human-money-postbox || true
    exit 1
  fi
fi

rm -f "${BIN_DEST}.prev"
echo "Updated Postbox binary to v${VER} (config.toml and postbox.redb untouched)."
EOF_UPDATER
  chmod 0755 "$UPDATER_DEST"
}

# --- Fast path: --update ---

if [[ "$UPDATE_ONLY" -eq 1 ]]; then
  if [[ -z "$MODE" ]]; then
    if [[ -f "${DOCKER_DIR}/docker-compose.yml" && ! -x "$BIN_DEST" ]]; then
      MODE="docker"
    else
      MODE="native"
    fi
  fi
  install_local_updater
  if [[ "$MODE" == "docker" ]]; then
    if [[ ! -f "${DOCKER_DIR}/docker-compose.yml" ]]; then
      echo "ERROR: ${DOCKER_DIR}/docker-compose.yml not found." >&2
      exit 1
    fi
    if [[ "$VERSION" != "latest" ]]; then
      PINNED_IMAGE="ghcr.io/${REPO,,}:${VERSION}"
      TMP_COMPOSE="$(mktemp)"
      HUMOCO_IMG="$PINNED_IMAGE" awk '
        BEGIN { img = ENVIRON["HUMOCO_IMG"]; done = 0 }
        /^[[:space:]]*image:[[:space:]]*ghcr\.io\// && !done {
          sub(/image:[[:space:]]*[^[:space:]]+/, "image: " img)
          done = 1
        }
        { print }
      ' "${DOCKER_DIR}/docker-compose.yml" > "$TMP_COMPOSE"
      mv "$TMP_COMPOSE" "${DOCKER_DIR}/docker-compose.yml"
      echo "Pinned Docker image to ${PINNED_IMAGE} in ${DOCKER_DIR}/docker-compose.yml"
    fi
    if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
      if [[ "$VERSION" == "latest" && -z "$LOCAL_BINARY" && "$FROM_SOURCE" -eq 0 ]]; then
        CURRENT_IMAGE="$(awk '/^[[:space:]]*image:[[:space:]]*ghcr\.io\// { sub(/^[[:space:]]*image:[[:space:]]*/, ""); sub(/[[:space:]]*$/, ""); print; exit }' "${DOCKER_DIR}/docker-compose.yml")"
        if [[ -n "$CURRENT_IMAGE" ]] && docker run --rm "$CURRENT_IMAGE" verify-release --help >/dev/null 2>&1; then
          exec "$UPDATER_DEST" --mode docker --docker-dir "$DOCKER_DIR"
        fi
        echo "NOTE: Bootstrapping signed Docker updater (current image predates verify-release)..."
      fi
      docker compose -f "${DOCKER_DIR}/docker-compose.yml" pull
      docker compose -f "${DOCKER_DIR}/docker-compose.yml" up -d
      echo "Updated Docker Compose deployment (config.toml and DB volume untouched)."
    fi
    exit 0
  fi
  if [[ "$VERSION" == "latest" && -z "$LOCAL_BINARY" && "$FROM_SOURCE" -eq 0 ]] && [[ -x "$BIN_DEST" ]] && "$BIN_DEST" verify-release --help >/dev/null 2>&1; then
    UPD_ARGS=(--mode native --config "${ETC_DIR}/config.toml")
    [[ "$SKIP_SYSTEMD" -eq 1 ]] && UPD_ARGS+=(--skip-restart)
    HUMOCO_POSTBOX_BIN="$BIN_DEST" exec "$UPDATER_DEST" "${UPD_ARGS[@]}"
  fi
  if [[ -z "$LOCAL_BINARY" && "$FROM_SOURCE" -eq 0 ]]; then
    echo "NOTE: Bootstrapping signed updater (installed binary predates verify-release)..."
  fi
  STAGE_BIN="${TMP_DIR}/${ASSET_NAME}"
  acquire_native_binary "$STAGE_BIN"
  chmod 0755 "$STAGE_BIN"
  CONF_FILE="${ETC_DIR}/config.toml"
  HEALTH_BIND=""
  if [[ -f "$CONF_FILE" ]]; then
    HEALTH_BIND="$("$STAGE_BIN" check-config --print-bind --config "$CONF_FILE" 2>/dev/null || "$STAGE_BIN" check-config --config "$CONF_FILE" >/dev/null)"
  fi
  mkdir -p "$(dirname "$BIN_DEST")"
  [[ -f "$BIN_DEST" ]] && cp -p "$BIN_DEST" "${BIN_DEST}.prev"
  cp "$STAGE_BIN" "${BIN_DEST}.tmp"
  chmod 0755 "${BIN_DEST}.tmp"
  mv -f "${BIN_DEST}.tmp" "$BIN_DEST"
  echo "Updated binary at ${BIN_DEST}"
  if [[ "$SKIP_SYSTEMD" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
    if ! systemctl restart human-money-postbox; then
      if [[ -f "${BIN_DEST}.prev" ]]; then
        echo "ERROR: systemctl restart failed after update; rolling back binary (DB untouched)..." >&2
        mv -f "${BIN_DEST}.prev" "$BIN_DEST"
        systemctl restart human-money-postbox || true
      fi
      exit 1
    fi
    if [[ -n "$HEALTH_BIND" ]]; then
      HEALTHY=0
      for _ in $(seq 1 10); do
        if systemctl is-active --quiet human-money-postbox && curl -fsS --max-time 2 "http://${HEALTH_BIND}/health" >/dev/null 2>&1; then
          HEALTHY=1
          break
        fi
        sleep 1
      done
      if [[ "$HEALTHY" -ne 1 && -f "${BIN_DEST}.prev" ]]; then
        echo "ERROR: /health failed after update; rolling back binary (DB untouched)..." >&2
        mv -f "${BIN_DEST}.prev" "$BIN_DEST"
        systemctl restart human-money-postbox || true
        exit 1
      fi
    fi
    echo "Restarted human-money-postbox systemd service (config.toml and DB untouched)."
  fi
  rm -f "${BIN_DEST}.prev"
  exit 0
fi

# --- Guided 6-step setup ---

echo "=== Human Money Postbox Server Installer ==="
echo "Detected: OS=${OS_ID} (${PKG_MGR}), Arch=${ARCH}, Docker=${DOCKER_AVAILABLE}"
echo

# [1/6] Mode & binary/image acquisition
echo "[1/6] Installation mode & binary setup"
if [[ -z "$MODE" ]]; then
  if [[ "$NON_INTERACTIVE" -eq 0 && "$DOCKER_AVAILABLE" -eq 1 ]]; then
    echo "  1) Native Linux binary + systemd service (recommended, ~15 MB RAM)"
    echo "  2) Docker Compose (postbox + Caddy Auto-HTTPS)"
    prompt_line MODE_CHOICE "Choose installation mode" "1"
    if [[ "$MODE_CHOICE" == "2" ]]; then
      MODE="docker"
    else
      MODE="native"
    fi
  else
    MODE="native"
  fi
fi

DOCKER_TAG="latest"
if [[ "$VERSION" != "latest" ]]; then
  DOCKER_TAG="$VERSION"
fi
DOCKER_IMAGE="ghcr.io/${REPO,,}:${DOCKER_TAG}"
CLI_BIN=""

if [[ "$MODE" == "docker" ]]; then
  CONF_FILE="${DOCKER_DIR}/config.toml"
  mkdir -p "$DOCKER_DIR"
  if [[ -n "$LOCAL_BINARY" && -x "$LOCAL_BINARY" ]]; then
    CLI_BIN="$LOCAL_BINARY"
  fi
  if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
    if [[ "$DOCKER_AVAILABLE" -ne 1 ]]; then
      echo "ERROR: Docker and 'docker compose' plugin are required for --mode docker." >&2
      exit 1
    fi
    echo "Pulling Docker image ${DOCKER_IMAGE}..."
    docker pull "$DOCKER_IMAGE"
  fi
else
  CONF_FILE="${ETC_DIR}/config.toml"
  STAGE_BIN="${TMP_DIR}/${ASSET_NAME}"
  acquire_native_binary "$STAGE_BIN"
  mkdir -p "$(dirname "$BIN_DEST")"
  cp "$STAGE_BIN" "${BIN_DEST}.tmp"
  chmod 0755 "${BIN_DEST}.tmp"
  mv -f "${BIN_DEST}.tmp" "$BIN_DEST"
  CLI_BIN="$BIN_DEST"
  echo "Installed binary to ${BIN_DEST}"
  if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
    create_system_user
  fi
  mkdir -p "$ETC_DIR" "$DATA_DIR" "$(dirname "$SERVICE_DEST")"
  chmod 0755 "$ETC_DIR"
  chmod 0700 "$DATA_DIR"
  if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
    chown -R humoco-postbox:humoco-postbox "${ROOT_PREFIX}/var/lib/human-money-postbox"
  fi
fi

GENERATED_KEY=0
GENERATED_ADMIN_PW=""
STAGE_CONF="${TMP_DIR}/config.toml"

if [[ -f "$CONF_FILE" ]]; then
  echo
  echo "Keeping existing ${CONF_FILE} (skipping configuration wizard)."
else
  # [2/6] Domain & /admin password (collected before generating config so URL is valid)
  echo
  echo "[2/6] Domain & admin panel password"
  PUBLIC_DOMAIN="sync.example.org"
  if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    prompt_line RAW_DOMAIN "Public domain for this postbox (e.g. sync.yourdomain.org)" "sync.example.org"
    PUBLIC_DOMAIN="$(normalize_domain "$RAW_DOMAIN")"
    if [[ -z "$PUBLIC_DOMAIN" ]]; then
      PUBLIC_DOMAIN="sync.example.org"
    fi
  fi
  PUBLIC_URL="https://${PUBLIC_DOMAIN}"

  ADMIN_PW=""
  if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    echo "Set a password for the /admin web dashboard (press Enter to auto-generate, or type 'skip'):"
    prompt_secret ADMIN_PW "Admin password"
    if [[ -z "$ADMIN_PW" ]]; then
      ADMIN_PW="$(generate_random_password)"
      GENERATED_ADMIN_PW="$ADMIN_PW"
      echo "Generated a strong random /admin password (shown again in the summary at the end)."
    elif [[ "$ADMIN_PW" == "skip" ]]; then
      ADMIN_PW=""
    fi
  fi

  # [3/6] Operator key & server mode
  echo
  echo "[3/6] Operator key & online voucher protection"
  GEN_MODE="public"
  if [[ -n "$ADMIN_PUBKEY" ]]; then
    if [[ ! "$ADMIN_PUBKEY" =~ ^[0-9a-fA-F]{64}$ ]]; then
      echo "ERROR: --admin-pubkey must be 64 hexadecimal characters." >&2
      exit 1
    fi
    ADMIN_PUBKEY="${ADMIN_PUBKEY,,}"
    GEN_MODE="hybrid"
  elif [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    echo "  1) Standalone without app (recommended): generate new operator keypair now (--mode public)"
    echo "  2) Hybrid with existing Human Money app key (Friends + Public)"
    echo "  3) Skip for now (online voucher protection stays unverified until configured)"
    prompt_line KEY_CHOICE "Choose operator key setup" "1"
    case "$KEY_CHOICE" in
      1)
        mkdir -p "$(dirname "$KEY_DEST")"
        if [[ -e "$KEY_DEST" ]]; then
          echo "ERROR: ${KEY_DEST} already exists — refusing to overwrite." >&2
          echo "Back it up/move it, or choose option 2 with its public key." >&2
          exit 1
        fi
        KEY_OUT="$(run_postbox_admin_keygen_to_host "$KEY_DEST")"
        ADMIN_PUBKEY="$(printf '%s\n' "$KEY_OUT" | sed -n 's/^admin_pubkey = "\([0-9a-fA-F]\{64\}\)".*/\1/p' | head -n 1)"
        if [[ ! "$ADMIN_PUBKEY" =~ ^[0-9a-fA-F]{64}$ ]]; then
          echo "ERROR: Failed to parse admin_pubkey from admin-keygen output." >&2
          exit 1
        fi
        ADMIN_PUBKEY="${ADMIN_PUBKEY,,}"
        GEN_MODE="public"
        GENERATED_KEY=1
        echo "Saved operator secret key to ${KEY_DEST} (chmod 0600)."
        ;;
      2)
        prompt_line INPUT_PK "Paste 64-hex admin_pubkey from your Human Money app" ""
        INPUT_PK="${INPUT_PK//[[:space:]]/}"
        if [[ ! "$INPUT_PK" =~ ^[0-9a-fA-F]{64}$ ]]; then
          echo "ERROR: admin_pubkey must be 64 hexadecimal characters." >&2
          exit 1
        fi
        ADMIN_PUBKEY="${INPUT_PK,,}"
        GEN_MODE="hybrid"
        ;;
      *)
        ADMIN_PUBKEY=""
        GEN_MODE="public"
        echo "WARNING: Online voucher protection will report 'unverified' until admin_pubkey + activate-lock are configured." >&2
        ;;
    esac
  fi

  if [[ -n "$ADMIN_PUBKEY" ]]; then
    run_postbox_cli generate-config --mode "$GEN_MODE" --admin-pubkey "$ADMIN_PUBKEY" --public-url "$PUBLIC_URL" > "$STAGE_CONF"
  else
    run_postbox_cli generate-config --mode "$GEN_MODE" --public-url "$PUBLIC_URL" > "$STAGE_CONF"
  fi

  if [[ "$MODE" == "docker" ]]; then
    set_toml_key_in_section "$STAGE_CONF" "server" "bind" "0.0.0.0:8080" "string"
    set_toml_key_in_section "$STAGE_CONF" "server" "db_path" "/var/lib/human-money-postbox/data/postbox.redb" "string"
    set_toml_key_in_section "$STAGE_CONF" "server" "trusted_proxy_hops" "1" "raw"
  else
    set_toml_key_in_section "$STAGE_CONF" "server" "db_path" "${DATA_DIR}/postbox.redb" "string"
  fi

  if [[ -n "$ADMIN_PW" ]]; then
    TOKEN_HASH="$(printf '%s\n' "$ADMIN_PW" | run_postbox_cli hash-token --stdin)"
    set_toml_key_in_section "$STAGE_CONF" "security" "admin_token_hash" "$TOKEN_HASH" "string"
    unset ADMIN_PW
  fi

  # [4/6] Mail assistant
  echo
  echo "[4/6] Outbound email setup (for registration verification)"
  if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    MAIL_DONE=0
    while [[ "$MAIL_DONE" -eq 0 ]]; do
      echo "  1) External SMTP server (recommended: Mailbox.org, Strato, Mailgun, etc.)"
      if [[ "$MODE" == "native" && "$PKG_MGR" == "apt" ]]; then
        echo "  2) Local send-only Postfix + OpenDKIM on 127.0.0.1:25 (Debian/Ubuntu)"
        echo "  3) No email for now (invite codes / PoW only)"
        prompt_line MAIL_CHOICE "Choose email mode" "1"
      else
        echo "  2) No email for now (invite codes / PoW only)"
        prompt_line MAIL_CHOICE "Choose email mode" "1"
        if [[ "$MAIL_CHOICE" == "2" ]]; then
          MAIL_CHOICE="3"
        fi
      fi

      case "$MAIL_CHOICE" in
        1)
          prompt_line SMTP_HOST "SMTP host (e.g. smtp.example.org)" ""
          prompt_line SMTP_PORT "SMTP port (587=STARTTLS, 465=TLS)" "587"
          if [[ -z "$SMTP_HOST" || ! "$SMTP_PORT" =~ ^[0-9]+$ || "$SMTP_PORT" -lt 1 || "$SMTP_PORT" -gt 65535 ]]; then
            echo "Invalid SMTP host or port — please try again." >&2
            continue
          fi
          TLS_DEFAULT="$(infer_smtp_tls_mode "$SMTP_HOST" "$SMTP_PORT")"
          prompt_line SMTP_USER "SMTP username (leave empty if unauthenticated loopback)" ""
          SMTP_PASS=""
          if [[ -n "$SMTP_USER" ]]; then
            prompt_secret SMTP_PASS "SMTP password"
          fi
          prompt_line FROM_ADDR "Sender email address" "noreply@${PUBLIC_DOMAIN}"
          set_toml_key_in_section "$STAGE_CONF" "email" "enabled" "true" "raw"
          set_toml_key_in_section "$STAGE_CONF" "email" "transport" "smtp" "string"
          set_toml_key_in_section "$STAGE_CONF" "email" "smtp_host" "$SMTP_HOST" "string"
          set_toml_key_in_section "$STAGE_CONF" "email" "smtp_port" "$SMTP_PORT" "raw"
          set_toml_key_in_section "$STAGE_CONF" "email" "smtp_tls_mode" "$TLS_DEFAULT" "string"
          set_toml_key_in_section "$STAGE_CONF" "email" "smtp_username" "$SMTP_USER" "string"
          set_toml_key_in_section "$STAGE_CONF" "email" "smtp_password" "$SMTP_PASS" "string"
          set_toml_key_in_section "$STAGE_CONF" "email" "from_address" "$FROM_ADDR" "string"
          unset SMTP_PASS
          echo "Configured external SMTP (${SMTP_HOST}:${SMTP_PORT}, tls=${TLS_DEFAULT})."
          MAIL_DONE=1
          ;;
        2)
          if [[ "$MODE" != "native" || "$PKG_MGR" != "apt" ]]; then
            echo "Local Postfix relay is only supported in native mode on Debian/Ubuntu." >&2
            continue
          fi
          if ! is_public_domain "$PUBLIC_DOMAIN"; then
            echo "Local Postfix relay requires a valid public domain (got '${PUBLIC_DOMAIN}')." >&2
            continue
          fi
          RELAY_SCRIPT=""
          if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/setup-mail-relay.sh" ]]; then
            RELAY_SCRIPT="${SCRIPT_DIR}/setup-mail-relay.sh"
          else
            RELAY_SCRIPT="${TMP_DIR}/setup-mail-relay.sh"
            if ! curl -fsSL "https://raw.githubusercontent.com/${REPO}/${BRANCH}/scripts/setup-mail-relay.sh" -o "$RELAY_SCRIPT"; then
              echo "WARNING: Failed to download setup-mail-relay.sh from GitHub (${BRANCH})." >&2
              echo "Please pick external SMTP (1) or no email for now (3)." >&2
              continue
            fi
          fi
          if bash "$RELAY_SCRIPT" --domain "$PUBLIC_DOMAIN" --config "$CONF_FILE"; then
            set_toml_key_in_section "$STAGE_CONF" "email" "enabled" "true" "raw"
            set_toml_key_in_section "$STAGE_CONF" "email" "transport" "smtp" "string"
            set_toml_key_in_section "$STAGE_CONF" "email" "smtp_host" "127.0.0.1" "string"
            set_toml_key_in_section "$STAGE_CONF" "email" "smtp_port" "25" "raw"
            set_toml_key_in_section "$STAGE_CONF" "email" "smtp_tls_mode" "plain" "string"
            set_toml_key_in_section "$STAGE_CONF" "email" "from_address" "noreply@${PUBLIC_DOMAIN}" "string"
            MAIL_DONE=1
          else
            echo "WARNING: Local Postfix setup failed (often outbound port 25 is blocked by your hoster)." >&2
            echo "Please pick external SMTP (1) or no email for now (3)." >&2
          fi
          ;;
        3)
          set_toml_key_in_section "$STAGE_CONF" "email" "enabled" "false" "raw"
          if prompt_yn "Allow Proof-of-Work (PoW) registrations in addition to invite codes?" "N"; then
            set_toml_key_in_section "$STAGE_CONF" "mode" "registration_gates" '["code", "pow"]' "raw"
          else
            set_toml_key_in_section "$STAGE_CONF" "mode" "registration_gates" '["code"]' "raw"
          fi
          echo "Disabled outbound email; invite-code registration configured."
          MAIL_DONE=1
          ;;
        *)
          echo "Please enter a valid option." >&2
          ;;
      esac
    done
  fi

  # Validate staged config BEFORE committing it live
  if [[ -n "$CLI_BIN" || ( "$MODE" == "docker" && "$DOCKER_AVAILABLE" -eq 1 ) ]]; then
    run_postbox_check_config "$STAGE_CONF"
  fi

  mkdir -p "$(dirname "$CONF_FILE")"
  mv "$STAGE_CONF" "$CONF_FILE"
  chmod 0600 "$CONF_FILE"
  if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
    if [[ "$MODE" == "docker" ]]; then
      chown 10001:10001 "$CONF_FILE"
    else
      chown humoco-postbox:humoco-postbox "$CONF_FILE"
    fi
  fi
  echo "Saved validated configuration to ${CONF_FILE}"
fi

FINAL_URL="$(get_toml_key_in_section "$CONF_FILE" "server" "public_base_url")"
DOMAIN="$(normalize_domain "$FINAL_URL")"

# [5/6] Service startup, HTTPS (Caddy) & firewall
echo
echo "[5/6] Service startup, autostart & HTTPS"

if [[ "$MODE" == "docker" ]]; then
  COMPOSE_FILE="${DOCKER_DIR}/docker-compose.yml"
  DOCKER_CADDYFILE="${DOCKER_DIR}/Caddyfile"
  if [[ -f "$COMPOSE_FILE" ]]; then
    echo "Keeping existing ${COMPOSE_FILE}"
  else
    USE_DOCKER_CADDY=0
    if ! ports_busy && is_public_domain "$DOMAIN"; then
      if [[ "$WITH_CADDY" -eq 1 ]]; then
        USE_DOCKER_CADDY=1
      elif [[ "$NON_INTERACTIVE" -eq 0 ]]; then
        if prompt_yn "Ports 80/443 are free. Include Caddy + Let's Encrypt HTTPS for ${DOMAIN} in docker-compose.yml?" "Y"; then
          USE_DOCKER_CADDY=1
        fi
      else
        USE_DOCKER_CADDY=1
      fi
    fi

    if [[ "$USE_DOCKER_CADDY" -eq 1 ]]; then
      cat > "$DOCKER_CADDYFILE" <<EOF
${DOMAIN} {
    header Strict-Transport-Security "max-age=31536000"
    reverse_proxy postbox:8080
}
EOF
      cat > "$COMPOSE_FILE" <<EOF
services:
  postbox:
    image: ${DOCKER_IMAGE}
    container_name: human-money-postbox
    restart: unless-stopped
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./config.toml:/etc/human-money-postbox/config.toml:ro
      - postbox_data:/var/lib/human-money-postbox/data
    expose:
      - "8080"

  caddy:
    image: caddy:2-alpine
    container_name: human-money-postbox-caddy
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
    depends_on:
      - postbox

volumes:
  postbox_data:
  caddy_data:
  caddy_config:
EOF
      if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
        ensure_firewall_http_https "$WITH_CADDY"
      fi
    else
      cat > "$COMPOSE_FILE" <<EOF
services:
  postbox:
    image: ${DOCKER_IMAGE}
    container_name: human-money-postbox
    restart: unless-stopped
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./config.toml:/etc/human-money-postbox/config.toml:ro
      - postbox_data:/var/lib/human-money-postbox/data

volumes:
  postbox_data:
EOF
      if ports_busy; then
        echo "Ports 80/443 are already in use — generated single-service Compose bound to 127.0.0.1:8080."
        print_proxy_snippets "$DOMAIN"
      fi
    fi
  fi

  if [[ "$SKIP_SYSTEMD" -eq 0 ]]; then
    docker compose -f "$COMPOSE_FILE" up -d
    echo "Docker Compose stack started (restart: unless-stopped)."
  fi
else
  if [[ -n "$SERVICE_SRC" && -f "$SERVICE_SRC" ]]; then
    cp "$SERVICE_SRC" "$SERVICE_DEST"
  elif [[ -f "./human-money-postbox.service" ]]; then
    cp "./human-money-postbox.service" "$SERVICE_DEST"
  elif [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/../docker/human-money-postbox.service" ]]; then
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
    fi
  fi

  if ports_busy; then
    echo "Ports 80/443 are already in use — keeping your existing web server untouched."
    print_proxy_snippets "$DOMAIN"
  elif is_public_domain "$DOMAIN"; then
    DO_CADDY=0
    if [[ "$WITH_CADDY" -eq 1 ]]; then
      DO_CADDY=1
    elif [[ "$NON_INTERACTIVE" -eq 0 ]]; then
      if prompt_yn "Ports 80/443 are free. Install Caddy + Let's Encrypt HTTPS for ${DOMAIN}?" "Y"; then
        DO_CADDY=1
      fi
    fi

    if [[ "$DO_CADDY" -eq 1 && "$SKIP_SYSTEMD" -eq 0 ]]; then
      ensure_firewall_http_https "$WITH_CADDY"
      if install_caddy_multi_distro; then
        apply_selinux_proxy_bool
        set_toml_key_in_section "$CONF_FILE" "server" "trusted_proxy_hops" "1" "raw"
        chown humoco-postbox:humoco-postbox "$CONF_FILE"
        systemctl restart human-money-postbox || true
        mkdir -p "$(dirname "$CADDY_FILE")"
        cat > "$CADDY_FILE" <<EOF
${DOMAIN} {
    header Strict-Transport-Security "max-age=31536000"
    reverse_proxy 127.0.0.1:8080
}
EOF
        systemctl enable --now caddy
        systemctl reload caddy || systemctl restart caddy
        echo "Caddy + Let's Encrypt HTTPS configured for https://${DOMAIN}"
      else
        echo "WARNING: Automatic Caddy installation is not supported for package manager '${PKG_MGR}'." >&2
        print_proxy_snippets "$DOMAIN"
      fi
    fi
  fi
fi

# [6/6] Lock delegation activation & summary
echo
echo "[6/6] Lock delegation & summary"
LOCK_ACTIVATED=0
if [[ "$GENERATED_KEY" -eq 1 && "$SKIP_SYSTEMD" -eq 0 ]] && is_public_domain "$DOMAIN"; then
  echo "Waiting up to 16s for https://${DOMAIN}/sync.php?info to become reachable..."
  HTTPS_READY=0
  for _ in 1 2 3 4 5 6 7 8; do
    if curl -fsS --max-time 3 "https://${DOMAIN}/sync.php?info" >/dev/null 2>&1; then
      HTTPS_READY=1
      break
    fi
    sleep 2
  done
  if [[ "$HTTPS_READY" -eq 1 ]]; then
    if run_postbox_cli activate-lock --url "https://${DOMAIN}" < "$KEY_DEST"; then
      LOCK_ACTIVATED=1
    else
      echo "WARNING: activate-lock failed — you can retry manually with the command below." >&2
    fi
  else
    echo "HTTPS endpoint is not reachable yet (DNS or reverse proxy still pending)."
  fi
fi

install_local_updater

echo
echo "================================================================"
echo " Human Money Postbox Installation Summary (${MODE})"
echo "================================================================"
echo "  Public URL:      ${FINAL_URL}"
echo "  Registration:    ${FINAL_URL}/register"
echo "  Admin panel:     ${FINAL_URL}/admin"
echo "  Config file:     ${CONF_FILE}"
if [[ "$MODE" == "docker" ]]; then
  echo "  Compose file:    ${DOCKER_DIR}/docker-compose.yml"
  echo "  Logs:            docker compose -f ${DOCKER_DIR}/docker-compose.yml logs -f"
  echo "  Update later:    sudo human-money-postbox-update"
else
  echo "  Database:        ${DATA_DIR}/postbox.redb"
  echo "  Status / Logs:   systemctl status human-money-postbox | journalctl -u human-money-postbox -f"
  echo "  Update later:    sudo human-money-postbox-update"
fi
if [[ -n "$GENERATED_ADMIN_PW" ]]; then
  echo
  echo "  Generated /admin password (save this now, shown once):"
  echo "    ${GENERATED_ADMIN_PW}"
fi
if [[ "$GENERATED_KEY" -eq 1 ]]; then
  echo
  echo "  Operator secret key (chmod 0600): ${KEY_DEST}"
  echo "  IMPORTANT: Back this key up offline (e.g. scp root@${DOMAIN}:${KEY_DEST} .)"
  echo "             and remove it from the server once lock delegation is active!"
  if [[ "$LOCK_ACTIVATED" -eq 1 && "$NON_INTERACTIVE" -eq 0 ]]; then
    if prompt_yn "Delete ${KEY_DEST} from this server NOW (only if you already backed it up offline)?" "N"; then
      rm -f "$KEY_DEST"
      echo "Removed ${KEY_DEST}."
    fi
  elif [[ "$LOCK_ACTIVATED" -eq 0 ]]; then
    echo
    echo "  Activate online voucher protection once HTTPS is reachable:"
    if [[ "$MODE" == "docker" ]]; then
      echo "    docker run --rm -i ${DOCKER_IMAGE} activate-lock --url ${FINAL_URL} < ${KEY_DEST}"
    else
      echo "    human-money-postbox activate-lock --url ${FINAL_URL} --sk-file ${KEY_DEST}"
    fi
  fi
fi
echo
echo "  Tips:"
echo "  - Configure optional alerts/reports (Email or ntfy/Gotify/Slack/Discord webhook) inside /admin."
echo "  - Always stop the server before backing up postbox.redb (never roll back an active lock DB!)."
echo "================================================================"
