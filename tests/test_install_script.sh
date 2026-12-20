#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${ROOT_DIR}/scripts/install.sh"
MAIL_SH="${ROOT_DIR}/scripts/setup-mail-relay.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

ok() {
  echo "OK: $1"
}

# 0. Syntax & optional shellcheck
bash -n "$INSTALL_SH" || fail "bash -n failed on scripts/install.sh"
bash -n "$MAIL_SH" || fail "bash -n failed on scripts/setup-mail-relay.sh"
ok "bash -n clean for install.sh and setup-mail-relay.sh"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$INSTALL_SH" || fail "shellcheck reported warnings in install.sh"
  ok "shellcheck clean for install.sh"
fi

# Locate or build binary (respect POSTBOX_BIN override; prefer newest built binary)
BIN="${POSTBOX_BIN:-}"
if [[ -z "$BIN" ]]; then
  REL_BIN="${ROOT_DIR}/rust/target/release/human-money-postbox"
  DBG_BIN="${ROOT_DIR}/rust/target/debug/human-money-postbox"
  if [[ -x "$DBG_BIN" && ( ! -x "$REL_BIN" || "$DBG_BIN" -nt "$REL_BIN" ) ]]; then
    BIN="$DBG_BIN"
  elif [[ -x "$REL_BIN" ]]; then
    BIN="$REL_BIN"
  else
    chrt -i 0 ionice -c 3 cargo build --manifest-path "${ROOT_DIR}/rust/Cargo.toml" --bin human-money-postbox --offline -j 8 --quiet
    BIN="$DBG_BIN"
  fi
fi
[[ -x "$BIN" ]] || fail "human-money-postbox binary not found at $BIN"

# 1. Section-aware TOML helper & special-character escaping
(
  # shellcheck disable=SC1090
  HUMOCO_INSTALL_LIB_ONLY=1 source "$INSTALL_SH"

  CFG="${TMP_DIR}/toml_test.toml"
  "$BIN" generate-config --mode public --public-url "https://toml.example.org" > "$CFG"

  set_toml_key_in_section "$CFG" "email" "enabled" "false" "raw"
  LOCK_ENABLED="$(get_toml_key_in_section "$CFG" "lock" "enabled")"
  EMAIL_ENABLED="$(get_toml_key_in_section "$CFG" "email" "enabled")"
  [[ "$EMAIL_ENABLED" == "false" ]] || fail "Expected [email].enabled=false, got '$EMAIL_ENABLED'"
  [[ "$LOCK_ENABLED" == "true" ]] || fail "Setting [email].enabled mutated [lock].enabled to '$LOCK_ENABLED'"

  SPECIAL_PASS='p"a\s&s$w0rd!'
  set_toml_key_in_section "$CFG" "email" "transport" "smtp" "string"
  set_toml_key_in_section "$CFG" "email" "smtp_host" "smtp.example.org" "string"
  set_toml_key_in_section "$CFG" "email" "smtp_port" "465" "raw"
  set_toml_key_in_section "$CFG" "email" "smtp_tls_mode" "$(infer_smtp_tls_mode "smtp.example.org" "465")" "string"
  set_toml_key_in_section "$CFG" "email" "smtp_password" "$SPECIAL_PASS" "string"
  ROUNDTRIP="$(get_toml_key_in_section "$CFG" "email" "smtp_password")"
  [[ "$ROUNDTRIP" == "$SPECIAL_PASS" ]] || fail "TOML special-char roundtrip mismatch: got '$ROUNDTRIP'"
  "$BIN" check-config --config "$CFG" >/dev/null || fail "check-config rejected TOML with special chars"

  # Multiline array rewrite (registration_gates from real generate-config output)
  set_toml_key_in_section "$CFG" "mode" "registration_gates" '["code"]' "raw"
  "$BIN" check-config --config "$CFG" >/dev/null || fail "check-config rejected rewritten multiline registration_gates=[\"code\"]"
  ! grep -q '"email"' "$CFG" || fail "stale multiline array element '\"email\"' remained after rewrite"
  set_toml_key_in_section "$CFG" "mode" "registration_gates" '["code", "pow"]' "raw"
  "$BIN" check-config --config "$CFG" >/dev/null || fail "check-config rejected rewritten registration_gates=[\"code\", \"pow\"]"

  # Inline # comment handling on quoted string values
  COMMENT_CFG="${TMP_DIR}/inline_comment.toml"
  cat > "$COMMENT_CFG" <<'EOF'
[server]
public_base_url = "https://comment.example.org" # inline comment
EOF
  COMMENT_URL="$(get_toml_key_in_section "$COMMENT_CFG" "server" "public_base_url")"
  [[ "$COMMENT_URL" == "https://comment.example.org" ]] || fail "inline comment leaked into value: '$COMMENT_URL'"

  # generate_random_password with and without openssl (must not SIGPIPE under pipefail)
  PW_SSL="$(generate_random_password)"
  [[ "${#PW_SSL}" -eq 24 && "$PW_SSL" =~ ^[A-Za-z0-9]{24}$ ]] || fail "Unexpected openssl password: '$PW_SSL'"
  NOSSL_DIR="${TMP_DIR}/no_ssl_bin"
  mkdir -p "$NOSSL_DIR"
  for tool in dd tr; do
    ln -sf "$(command -v "$tool")" "${NOSSL_DIR}/${tool}"
  done
  PW_FALLBACK="$(PATH="$NOSSL_DIR" generate_random_password)"
  [[ "${#PW_FALLBACK}" -eq 24 && "$PW_FALLBACK" =~ ^[A-Za-z0-9]{24}$ ]] || fail "Unexpected fallback password: '$PW_FALLBACK'"

  # Verify missing key fails loudly instead of silently succeeding
  if set_toml_key_in_section "$CFG" "email" "nonexistent_key" "foo" "string" 2>/dev/null; then
    fail "Expected failure when updating missing TOML key"
  fi
  [[ "$(infer_smtp_tls_mode "127.0.0.1" "25")" == "plain" ]] || fail "Expected plain TLS for loopback:25"
  [[ "$(infer_smtp_tls_mode "smtp.example.org" "587")" == "starttls" ]] || fail "Expected starttls for 587"
  [[ "$(normalize_domain "HTTPS://Sync.Example.ORG:443/sync.php")" == "sync.example.org" ]] || fail "normalize_domain failed"
)
ok "Section-aware TOML (incl. multiline arrays & inline comments), password gen (no SIGPIPE), TLS inference, and missing-key guard"

# 2. Isolated Native non-interactive install
NATIVE_ROOT="${TMP_DIR}/native"
bash "$INSTALL_SH" --root "$NATIVE_ROOT" --binary "$BIN" --non-interactive >/dev/null
NATIVE_BIN="${NATIVE_ROOT}/usr/local/bin/human-money-postbox"
NATIVE_CONF="${NATIVE_ROOT}/etc/human-money-postbox/config.toml"
NATIVE_SVC="${NATIVE_ROOT}/etc/systemd/system/human-money-postbox.service"
[[ -x "$NATIVE_BIN" ]] || fail "Native binary missing"
[[ -f "$NATIVE_CONF" ]] || fail "Native config.toml missing"
[[ -f "$NATIVE_SVC" ]] || fail "Native systemd unit missing"
MODE_OCT="$(stat -c '%a' "$NATIVE_CONF")"
[[ "$MODE_OCT" == "600" ]] || fail "Expected config.toml mode 600, got $MODE_OCT"
"$BIN" check-config --config "$NATIVE_CONF" >/dev/null || fail "Native config.toml failed check-config"
ok "Isolated native install generated valid config.toml (0600) and systemd unit"

# 3. --update preserves config.toml and postbox.redb bit-for-bit
mkdir -p "${NATIVE_ROOT}/var/lib/human-money-postbox/data"
printf 'custom-config-marker\n' >> "$NATIVE_CONF"
printf 'dummy-redb-marker-12345\n' > "${NATIVE_ROOT}/var/lib/human-money-postbox/data/postbox.redb"
CFG_HASH_BEFORE="$(sha256sum "$NATIVE_CONF" | awk '{print $1}')"
DB_HASH_BEFORE="$(sha256sum "${NATIVE_ROOT}/var/lib/human-money-postbox/data/postbox.redb" | awk '{print $1}')"
bash "$INSTALL_SH" --root "$NATIVE_ROOT" --binary "$BIN" --update >/dev/null
[[ "$(sha256sum "$NATIVE_CONF" | awk '{print $1}')" == "$CFG_HASH_BEFORE" ]] || fail "--update modified config.toml"
[[ "$(sha256sum "${NATIVE_ROOT}/var/lib/human-money-postbox/data/postbox.redb" | awk '{print $1}')" == "$DB_HASH_BEFORE" ]] || fail "--update modified postbox.redb"
ok "--update preserved config.toml and postbox.redb bit-for-bit"

# 4. Hybrid mode with explicit --admin-pubkey
HYBRID_ROOT="${TMP_DIR}/hybrid"
ADMIN_PK="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
bash "$INSTALL_SH" --root "$HYBRID_ROOT" --binary "$BIN" --admin-pubkey "$ADMIN_PK" --non-interactive >/dev/null
HYBRID_CONF="${HYBRID_ROOT}/etc/human-money-postbox/config.toml"
grep -q "^admin_pubkey = \"${ADMIN_PK}\"$" "$HYBRID_CONF" || fail "Hybrid admin_pubkey missing"
grep -q '^enable_admin_app = true$' "$HYBRID_CONF" || fail "Hybrid enable_admin_app != true"
"$BIN" check-config --config "$HYBRID_CONF" >/dev/null || fail "Hybrid config.toml failed check-config"
ok "Hybrid install with --admin-pubkey generated valid config.toml"

# 5. Isolated Docker Compose mode with --binary
DOCKER_ROOT="${TMP_DIR}/docker"
bash "$INSTALL_SH" --mode docker --root "$DOCKER_ROOT" --binary "$BIN" --non-interactive --skip-systemd >/dev/null
DOCKER_DIR="${DOCKER_ROOT}/opt/human-money-postbox"
[[ -f "${DOCKER_DIR}/config.toml" ]] || fail "Docker config.toml missing"
[[ -f "${DOCKER_DIR}/docker-compose.yml" ]] || fail "Docker docker-compose.yml missing"
grep -q '^bind = "0.0.0.0:8080"$' "${DOCKER_DIR}/config.toml" || fail "Docker bind != 0.0.0.0:8080"
grep -q '^db_path = "/var/lib/human-money-postbox/data/postbox.redb"$' "${DOCKER_DIR}/config.toml" || fail "Docker db_path mismatch"
grep -q 'restart: unless-stopped' "${DOCKER_DIR}/docker-compose.yml" || fail "Docker compose missing restart policy"
"$BIN" check-config --config "${DOCKER_DIR}/config.toml" >/dev/null || fail "Docker config.toml failed check-config"
ok "Isolated Docker mode generated valid config.toml and docker-compose.yml"

# 6. Piped stdin execution (simulates `curl -fsSL ... | sudo bash`)
PIPE_ROOT="${TMP_DIR}/piped"
PIPE_ERR="${TMP_DIR}/piped.stderr"
bash -s -- --root "$PIPE_ROOT" --binary "$BIN" --non-interactive < "$INSTALL_SH" >/dev/null 2>"$PIPE_ERR" || fail "Piped install failed: $(cat "$PIPE_ERR")"
! grep -q "unbound variable" "$PIPE_ERR" || fail "Piped install hit unbound variable: $(cat "$PIPE_ERR")"
"$BIN" check-config --config "${PIPE_ROOT}/etc/human-money-postbox/config.toml" >/dev/null || fail "Piped install config.toml invalid"
ok "Piped stdin execution succeeded with zero unbound-variable errors"

# 7. Docker mode WITHOUT --binary via strict fake docker shim (proves container bind-mounts & keygen)
FAKE_BIN="${TMP_DIR}/fakebin"
DOCKER_LOG="${TMP_DIR}/docker_shim.log"
DOCKER_SHIM_ROOT="${TMP_DIR}/docker_shim_root"
mkdir -p "$FAKE_BIN"
cat > "${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "\$*" >> "${DOCKER_LOG}"
sub="\${1:-}"
if [[ \$# -gt 0 ]]; then
  shift
fi
case "\$sub" in
  compose)
    if [[ "\${1:-}" == "version" ]]; then
      echo "Docker Compose version v2.29.0"
      exit 0
    fi
    exit 0
    ;;
  pull)
    exit 0
    ;;
  run)
    mounted_cfg=""
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        --rm|-i|-it) shift ;;
        -v)
          spec="\${2:?}"
          host_p="\${spec%%:*}"
          rest="\${spec#*:}"
          cont_p="\${rest%%:*}"
          if [[ "\$cont_p" == "/tmp/check-config.toml" ]]; then
            mounted_cfg="\$host_p"
          fi
          shift 2
          ;;
        *)
          # Image name
          shift
          break
          ;;
      esac
    done
    # Forward remaining command to real binary, rejecting unmounted host paths!
    cmd="\${1:-}"
    if [[ "\$cmd" == "check-config" ]]; then
      cfg_arg="\${3:-}"
      if [[ "\$cfg_arg" != "/tmp/check-config.toml" || -z "\$mounted_cfg" ]]; then
        echo "FAKE_DOCKER_ERROR: check-config called without /tmp/check-config.toml mount (arg=\$cfg_arg)" >&2
        exit 99
      fi
      exec "${BIN}" check-config --config "\$mounted_cfg"
    elif [[ "\$cmd" == "admin-keygen" ]]; then
      for a in "\$@"; do
        if [[ "\$a" == "--out-key" ]]; then
          echo "FAKE_DOCKER_ERROR: admin-keygen must not pass --out-key inside ephemeral container" >&2
          exit 98
        fi
      done
      exec "${BIN}" "\$@"
    fi
    exec "${BIN}" "\$@"
    ;;
  *)
    echo "FAKE_DOCKER_ERROR: unexpected subcommand \$sub" >&2
    exit 97
    ;;
esac
EOF
chmod +x "${FAKE_BIN}/docker"

SHIM_KEY="${TMP_DIR}/docker_admin.key"
KEYGEN_OUT="$(PATH="${FAKE_BIN}:${PATH}" bash -c '
  set -euo pipefail
  source <(sed -n "/^run_postbox_cli()/,/^create_system_user()/p" "$1" | sed "\$d")
  MODE=docker
  DOCKER_AVAILABLE=1
  DOCKER_IMAGE="ghcr.io/human-money-project/human-money-postbox:latest"
  CLI_BIN=""
  SKIP_SYSTEMD=1
  run_postbox_admin_keygen_to_host "$2"
' _ "$INSTALL_SH" "$SHIM_KEY")"
printf '%s\n' "$KEYGEN_OUT" | grep -Eq '^admin_pubkey = "[0-9a-f]{64}"$' || fail "Unexpected keygen stdout: $KEYGEN_OUT"
! printf '%s\n' "$KEYGEN_OUT" | grep -q 'admin_secret_key' || fail "Secret leaked to stdout!"
[[ "$(stat -c '%a' "$SHIM_KEY")" == "600" ]] || fail "Docker admin key file must be chmod 0600"

PATH="${FAKE_BIN}:${PATH}" bash "$INSTALL_SH" --mode docker --root "$DOCKER_SHIM_ROOT" --non-interactive --skip-systemd >/dev/null
grep -q ':/tmp/check-config.toml:ro' "$DOCKER_LOG" || fail "Docker check-config did not bind-mount /tmp/check-config.toml:ro"
"$BIN" check-config --config "${DOCKER_SHIM_ROOT}/opt/human-money-postbox/config.toml" >/dev/null || fail "Docker shim config.toml invalid"
ok "Docker mode WITHOUT --binary passed strict fake-docker shim (bind-mount check-config + host 0600 keygen)"
