# Human Money Postbox Server (Rust) — Deployment Guide

Choose **Option A (Docker + Caddy)** for a self-contained container stack with automatic Let's Encrypt HTTPS, or **Option B (`install.sh`)** for an interactive multi-distro Linux VPS setup (native `systemd` or Docker Compose).

---

## Option A: Docker + Automatic HTTPS (Caddy)

1. Place `docker-compose.yml`, `Caddyfile`, and your `config.toml` in the same folder.
2. In `Caddyfile`, replace `sync.example.org` with your real domain (DNS A/AAAA pointing to this server).
3. In `config.toml`, set `public_base_url = "https://your-domain"` and configure `security.admin_token_hash`:
   ```bash
   docker run --rm ghcr.io/human-money-project/human-money-postbox:latest hash-token
   ```
4. Start the stack:
   ```bash
   docker compose up -d
   ```

**Local source build (optional, without GHCR pull):**
```bash
docker buildx build --build-context humoco-proto=../humoco-proto -t ghcr.io/human-money-project/human-money-postbox:latest .
```

**Update:**
```bash
docker compose pull && docker compose up -d
```

---

## Option B: Interactive Multi-Distro Installer (`scripts/install.sh`)

Run directly over SSH (works on Debian, Ubuntu, Fedora, Rocky/Alma, Arch, openSUSE, and Alpine; supports both Native `systemd` and Docker Compose when Docker is installed):

```bash
curl -fsSL https://raw.githubusercontent.com/Human-Money-Project/human-money-postbox/dev/scripts/install.sh -o install.sh && sudo bash install.sh
```

The interactive wizard guides you through mode selection (`native` or `docker`), domain & `/admin` password (hashed securely via `hash-token --stdin`), headless `admin-keygen` + automatic `activate-lock`, email setup (external SMTP, local Postfix+OpenDKIM on Debian/Ubuntu, or invite-codes/PoW only), config validation (`check-config`), `systemd`/Docker autostart, `ufw`/`firewalld`/SELinux setup, and automatic Caddy + Let's Encrypt HTTPS. If ports 80/443 are already used by nginx/Apache/Caddy, existing services are left untouched and Caddy + Nginx reverse-proxy snippets are printed.

**Update (verified `@sha256:...` digest when installed via `install.sh`):**
```bash
sudo human-money-postbox-update
```

*(Manual Compose fallback without `install.sh`: `docker compose pull && docker compose up -d`. Legacy one-time bootstrap: `sudo bash install.sh --update`.)*

---

## Outbound Email (Loopback SMTP vs. `sendmail`)

Because the `systemd` unit runs hardened (`NoNewPrivileges=true`, `RestrictSUIDSGID=true`), Postfix's `sendmail` (`postdrop` SGID) binary may fail to submit mail. Prefer **SMTP** — either an external SMTP relay (`587`/`starttls` or `465`/`tls`), or a strict loopback-only send-only relay on `127.0.0.1:25` (`smtp_tls_mode = "plain"`).

On a Debian/Ubuntu VPS where outbound TCP port `25` is open and no local MTA is installed, you can set up a locked-down Postfix + OpenDKIM send-only relay:

```bash
sudo bash scripts/setup-mail-relay.sh --domain sync.yourdomain.org
```

The script checks that local port `25` is free and outbound port `25` is reachable, binds strictly to `127.0.0.1:25` (IPv4-only), signs outgoing mail with 2048-bit RSA DKIM, and prints the required `SPF`, `DKIM`, `DMARC`, and `PTR`/rDNS records plus the `[email]` config block.

---

## Backups

The entire server state lives inside the configured `db_path` (default `/var/lib/human-money-postbox/data/postbox.redb` or Docker volume `postbox_data`):
```bash
# Stop service briefly for a clean snapshot, copy the .redb file + /etc/human-money-postbox/config.toml, and start again:
sudo systemctl stop human-money-postbox && sudo cp /var/lib/human-money-postbox/data/postbox.redb /root/postbox-backup.redb && sudo systemctl start human-money-postbox
```
