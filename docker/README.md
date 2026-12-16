# HuMoCo Rust Sync Server — Deployment Guide

Choose **Option A (Docker + Caddy)** for a self-contained container stack with automatic Let's Encrypt HTTPS, or **Option B (`install.sh` + `systemd`)** for a bare-metal Linux VPS (Debian / Ubuntu).

---

## Option A: Docker + Automatic HTTPS (Caddy)

1. Place `docker-compose.yml`, `Caddyfile`, and your `config.toml` in the same folder.
2. In `Caddyfile`, replace `sync.example.org` with your real domain (DNS A/AAAA pointing to this server).
3. In `config.toml`, set `public_base_url = "https://your-domain"` and configure `security.admin_token_hash`:
   ```bash
   docker run --rm ghcr.io/human-money-project/humoco-sync:latest hash-token
   ```
4. Start the stack:
   ```bash
   docker compose up -d
   ```

**Local source build (optional, without GHCR pull):**
```bash
docker buildx build --build-context humoco-proto=../humoco-proto -t ghcr.io/human-money-project/humoco-sync:latest .
```

**Update:**
```bash
docker compose pull && docker compose up -d
```

---

## Option B: Linux VPS (`scripts/install.sh` + `systemd`)

1. Download or copy `install.sh` (and optionally your `config.toml` in the same folder).
2. Run as root:
   ```bash
   sudo bash install.sh
   ```
   The installer verifies the SHA-256 checksum, creates system user `humoco-sync`, installs `/usr/local/bin/humoco-sync-server` + `systemd` service, prompts for domain & optional admin password (via `hash-token`), and optionally sets up official Caddy + Let's Encrypt if ports 80/443 are free.
   If ports 80/443 are already used by nginx/Apache/Caddy, existing services are left untouched and a 3-line reverse-proxy snippet is printed.

**Update binary only (preserves `config.toml` and database):**
```bash
sudo bash install.sh --update
```

---

## Backups

The entire server state lives inside the configured `db_path` (default `/var/lib/humoco-sync/data/humoco-sync.redb` or Docker volume `humoco_sync_data`):
```bash
# Stop service briefly for a clean snapshot, copy the .redb file + /etc/humoco-sync/config.toml, and start again:
sudo systemctl stop humoco-sync && sudo cp /var/lib/humoco-sync/data/humoco-sync.redb /root/humoco-sync-backup.redb && sudo systemctl start humoco-sync
```
