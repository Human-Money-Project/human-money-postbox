#!/usr/bin/env bash
set -euo pipefail

# Fail-closed send-only Postfix + OpenDKIM setup for Debian/Ubuntu VPS hosts.
# Binds strictly to 127.0.0.1:25 (IPv4-only) so hardened systemd services
# (NoNewPrivileges=true / RestrictSUIDSGID=true) can send email without sendmail/postdrop SGID.

DOMAIN=""
SELECTOR="mail"
CONFIG_FILE="/etc/human-money-postbox/config.toml"
SKIP_PORT25_CHECK=0

usage() {
  cat <<'EOF'
Usage: setup-mail-relay.sh --domain <fqdn> [OPTIONS]
  --domain <fqdn>       Public sender domain (e.g. hmsync.example.org) [required]
  --selector <name>     DKIM selector (default: mail)
  --config <path>       Postbox config.toml path for summary snippet (default: /etc/human-money-postbox/config.toml)
  --skip-port25-check   Skip outbound TCP/25 connectivity preflight check
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:?Missing value for --domain}"; shift 2 ;;
    --selector) SELECTOR="${2:?Missing value for --selector}"; shift 2 ;;
    --config) CONFIG_FILE="${2:?Missing value for --config}"; shift 2 ;;
    --skip-port25-check) SKIP_PORT25_CHECK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (e.g. sudo bash scripts/setup-mail-relay.sh --domain ...)." >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "ERROR: This script supports Debian/Ubuntu systems (apt-get required)." >&2
  exit 1
fi

DOMAIN="${DOMAIN#https://}"
DOMAIN="${DOMAIN#http://}"
DOMAIN="${DOMAIN%%/*}"
DOMAIN="${DOMAIN,,}"

if [[ ! "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || [[ "$DOMAIN" == "localhost" ]]; then
  echo "ERROR: --domain must be a valid public FQDN (got '${DOMAIN}')." >&2
  exit 1
fi

if [[ ! "$SELECTOR" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  echo "ERROR: --selector must match [a-z0-9][a-z0-9-]{0,31} (got '${SELECTOR}')." >&2
  exit 1
fi

# Fail closed if local port 25 is already in use (never clobber existing exim4/postfix/mailcow).
if command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -Eq ':25[[:space:]]'; then
  echo "ERROR: Local TCP port 25 is already in use. Aborting to avoid overwriting an existing mail server." >&2
  exit 1
elif command -v lsof >/dev/null 2>&1 && lsof -i :25 >/dev/null 2>&1; then
  echo "ERROR: Local TCP port 25 is already in use. Aborting to avoid overwriting an existing mail server." >&2
  exit 1
fi

# Verify outbound TCP/25 connectivity before installing packages.
if [[ "$SKIP_PORT25_CHECK" -eq 0 ]]; then
  echo "Checking outbound TCP port 25..."
  PORT25_OK=0
  for probe_host in gmail-smtp-in.l.google.com alt1.gmail-smtp-in.l.google.com; do
    if timeout 5 bash -c "exec 3<>/dev/tcp/${probe_host}/25" >/dev/null 2>&1; then
      PORT25_OK=1
      break
    fi
  done
  if [[ "$PORT25_OK" -ne 1 ]]; then
    echo "ERROR: Outbound TCP port 25 appears blocked by your VPS hoster." >&2
    echo "Configure an external SMTP relay in ${CONFIG_FILE} (port 587 STARTTLS or 465 TLS), or ask your hoster to unblock port 25." >&2
    exit 1
  fi
fi

export DEBIAN_FRONTEND=noninteractive
echo "postfix postfix/mailname string ${DOMAIN}" | debconf-set-selections
echo "postfix postfix/main_mailer_type string Internet Site" | debconf-set-selections

apt-get update -qq
apt-get install -y -qq --no-install-recommends postfix opendkim opendkim-tools ca-certificates dnsutils

# Strict loopback-only, IPv4-only send-only MTA
postconf -e "myhostname = ${DOMAIN}"
postconf -e "myorigin = ${DOMAIN}"
postconf -e "mydestination = localhost"
postconf -e "inet_interfaces = loopback-only"
postconf -e "inet_protocols = ipv4"
postconf -e "mynetworks = 127.0.0.0/8"
postconf -e "relayhost ="
postconf -e "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination"
postconf -e "smtp_tls_security_level = may"
postconf -e "smtp_tls_loglevel = 1"
postconf -e "smtp_tls_CApath = /etc/ssl/certs"
postconf -e "smtpd_banner = \$myhostname ESMTP"
postconf -e "biff = no"
postconf -e "append_dot_mydomain = no"
postconf -e "milter_default_action = accept"
postconf -e "milter_protocol = 6"
postconf -e "smtpd_milters = inet:127.0.0.1:8891"
postconf -e "non_smtpd_milters = inet:127.0.0.1:8891"

# OpenDKIM 2048-bit RSA key & milter config
mkdir -p "/etc/opendkim/keys/${DOMAIN}"
if [[ ! -f "/etc/opendkim/keys/${DOMAIN}/${SELECTOR}.private" ]]; then
  opendkim-genkey -b 2048 -d "${DOMAIN}" -D "/etc/opendkim/keys/${DOMAIN}" -s "${SELECTOR}"
fi

cat > /etc/opendkim/KeyTable <<EOF
${SELECTOR}._domainkey.${DOMAIN} ${DOMAIN}:${SELECTOR}:/etc/opendkim/keys/${DOMAIN}/${SELECTOR}.private
EOF

cat > /etc/opendkim/SigningTable <<EOF
*@${DOMAIN} ${SELECTOR}._domainkey.${DOMAIN}
EOF

cat > /etc/opendkim/TrustedHosts <<EOF
127.0.0.1
localhost
${DOMAIN}
EOF

cat > /etc/opendkim.conf <<'EOF'
Syslog                  yes
SyslogSuccess           yes
LogWhy                  yes
UMask                   007
Mode                    s
Canonicalization        relaxed/simple
OversignHeaders         From
UserID                  opendkim
Socket                  inet:8891@127.0.0.1
PidFile                 /run/opendkim/opendkim.pid
TrustAnchorFile         /usr/share/dns/root.key
KeyTable                /etc/opendkim/KeyTable
SigningTable            refile:/etc/opendkim/SigningTable
ExternalIgnoreList      refile:/etc/opendkim/TrustedHosts
InternalHosts           refile:/etc/opendkim/TrustedHosts
EOF

chown -R opendkim:opendkim /etc/opendkim
chmod 0750 /etc/opendkim /etc/opendkim/keys "/etc/opendkim/keys/${DOMAIN}"
chmod 0600 "/etc/opendkim/keys/${DOMAIN}/${SELECTOR}.private"
chmod 0644 "/etc/opendkim/keys/${DOMAIN}/${SELECTOR}.txt"

systemctl enable opendkim postfix
systemctl restart opendkim
systemctl restart postfix

PUB_IPV4="$(dig +short A "${DOMAIN}" | grep -E '^[0-9.]+$' | head -n 1 || true)"
CURRENT_PTR=""
if [[ -n "$PUB_IPV4" ]]; then
  CURRENT_PTR="$(dig +short -x "${PUB_IPV4}" | head -n 1 || true)"
fi
DKIM_VALUE="$(tr -d '\n\t' < "/etc/opendkim/keys/${DOMAIN}/${SELECTOR}.txt" | sed -n 's/.*"\(v=DKIM1;.*\)"[[:space:]]*)*.*/\1/p' | sed 's/"[[:space:]]*"//g')"

echo
echo "=== Postfix + OpenDKIM Ready (127.0.0.1:25, IPv4-only, send-only) ==="
echo
echo "Configure [email] in ${CONFIG_FILE}:"
cat <<EOF
[email]
enabled = true
transport = "smtp"
smtp_host = "127.0.0.1"
smtp_port = 25
smtp_username = ""
smtp_password = ""
smtp_tls_mode = "plain"
from_address = "noreply@${DOMAIN}"
EOF
echo
echo "Set these DNS records for reliable inbox delivery (SPF / DKIM / DMARC / PTR):"
echo "  1. TXT  ${DOMAIN}"
echo "          v=spf1 ip4:${PUB_IPV4:-<YOUR_SERVER_IPV4>} -all"
echo "  2. TXT  ${SELECTOR}._domainkey.${DOMAIN}"
if [[ -n "$DKIM_VALUE" ]]; then
  echo "          ${DKIM_VALUE}"
else
  echo "          (see /etc/opendkim/keys/${DOMAIN}/${SELECTOR}.txt)"
fi
echo "  3. TXT  _dmarc.${DOMAIN}"
echo "          v=DMARC1; p=quarantine;"
echo "  4. PTR  ${PUB_IPV4:-<YOUR_SERVER_IPV4>} -> ${DOMAIN}"
if [[ -n "$CURRENT_PTR" ]]; then
  echo "          (current PTR: ${CURRENT_PTR})"
fi
