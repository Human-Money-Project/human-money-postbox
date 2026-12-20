<div align="center">

<img src="https://raw.githubusercontent.com/Human-Money-Project/.github/main/profile/assets/logo-256.png" alt="Human Money (HuMoCo) Logo" width="84" />

# `human-money-postbox` — Human Money Postbox & Lock Server (Rust & PHP)

**Version:** `0.4.14` · **Protocol:** `protocol_version = 1` · **License:** Apache-2.0

</div>

Run a zero-knowledge community mailbox, encrypted backup store, and preventive double-spend lock in **5 minutes** on ordinary PHP shared web hosting or a small Linux VPS — keeping community infrastructure decentralized without giving servers access to plaintext vouchers, contacts, or balances.

**`human-money-postbox`** provides two wire-compatible implementations for **Human Money (HuMoCo)** Launch v1.0:

1. **`php/` (`sync.php`)** — Zero-dependency PHP (≥ 8.1 + `ext-sodium`, `hash('sha3-256')`) drop-in (`sync.php`, `lock_handler.php`) built for shared hosting and friend circles without server admin overhead. Also distributed as an overwrite-safe 7-file update ZIP (`./scripts/build-php-release.sh`) or exported directly from **Settings → Own Online Postbox** in `human-money-app`.
2. **`rust/` (`human-money-postbox`)** — High-performance, `#![forbid(unsafe_code)]`, async Rust daemon (`axum` + `tokio` + `redb`) built for public community hosting, VPS deployments, hybrid friend+public operation, storage pool isolation, quota profiles, and web/API self-service.

Both runtimes implement [`SPEC.md`](SPEC.md) identically across comfort channels (`card`, `card_delta`, `wot`, `backup`, `backup_delta`, ticket-authenticated `HMPOST02` `post` inbox, `media`), orderly server sunset (`422 server_draining` + `max_active_lock_quarter`), and account-bound lock tickets (`allow_pow_tickets = false` by default). The Rust daemon links sibling [`humoco-proto`](https://github.com/Human-Money-Project/humoco-proto) via relative path (`../../humoco-proto` in `rust/Cargo.toml`).

> **Cooperative `N = 1` Model, Coexistence & High Availability (`SPEC.md` §7.2, [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md)):** Launch v1.0 intentionally uses **strictly one fixed cooperative server per voucher (`N = 1`)** — short outages degrade cleanly to Offline-Yellow, guided 2-step relocation preserves continuity, and server dishonesty self-exposes via `EquivocationProof` (+ Layer-1 SST V5). Running an HA cluster behind one `lock_pub` requires **strictly one active writer + synchronous replication (`RPO = 0`, fencing/STONITH before HTTP `200`)** — never Active-Active or async failover. Read-only replicas or CDNs for immutable static `.lock` files are safe. `human-money-postbox` coexists permanently on equal footing with Phase-2 cooperative notary cells in [`human-money-node`](https://github.com/Human-Money-Project/human-money-node) (`v2.0.0-alpha.1`).

See also [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md), [`php/README.md`](php/README.md), [`formal/README.md`](formal/README.md) (TLA+ proofs), [`AGENTS.md`](AGENTS.md), and [`STATUS.md`](STATUS.md).

---

## Quick Start: Rust Server (1-Command SSH Installer)

Set up a complete, production-ready Linux server (Debian, Ubuntu, Fedora, Rocky/Alma, Arch, openSUSE, Alpine) directly over SSH — interactively guiding you through **Native (`systemd`) vs. Docker Compose**, **domain & `/admin` password**, **headless `admin-keygen` & `activate-lock`**, **email setup** (external SMTP, local Postfix+OpenDKIM on Debian/Ubuntu, or invite-codes/PoW only), **firewall (`ufw`/`firewalld`)**, and **automatic Caddy Let's Encrypt HTTPS**:

```bash
curl -fsSL https://raw.githubusercontent.com/Human-Money-Project/human-money-postbox/dev/scripts/install.sh -o install.sh && sudo bash install.sh
```

Direct piping also works interactively (prompts read from `/dev/tty`):

```bash
curl -fsSL https://raw.githubusercontent.com/Human-Money-Project/human-money-postbox/dev/scripts/install.sh | sudo bash
```

**Update later (verifies offline Ed25519 signature + `check-config` + auto-rollback; preserves `config.toml` and database):**

```bash
sudo human-money-postbox-update
```

> Installed automatically by `install.sh` for both Native (`systemd`) and Docker Compose (pulls the verified `@sha256:...` digest). On already-running servers without an operator key yet, simply open **`/admin`** and use the guided **one-time in-browser activation** (the Ed25519 secret key is generated and downloaded locally and never leaves your browser). The `/admin` dashboard also checks silently once every 24h (zero telemetry; disable via `[updates] enabled = false`) and alerts once on `security: true` releases. Pass `--mode docker`, `--from-source`, or `--branch <ref>` to `install.sh` when needed; see [`docker/README.md`](docker/README.md) and [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) §8–§9.

**Maintainer offline release signing:** Reuses the existing `~/humoco-keys/release-v1.key.json` key (separate `HUMOCO-POSTBOX-RELEASE-MANIFEST-V1\n` domain prefix):

```bash
bash scripts/publish-release.sh v0.4.11
```

### Manual Build from Source

```bash
git clone https://github.com/Human-Money-Project/humoco-proto.git
git clone https://github.com/Human-Money-Project/human-money-postbox.git
cd human-money-postbox/rust
cargo build --release
./target/release/human-money-postbox generate-config --admin-pubkey <64-hex-pubkey> --data-dir d-0000000000000000 > ../config.toml
./target/release/human-money-postbox check-config --config ../config.toml
./target/release/human-money-postbox serve --config ../config.toml
```

**Headless lock activation (without the app):** If you set up manually without `install.sh`, generate an operator keypair locally, put only `admin_pubkey` into `config.toml`, start the server, and activate the signed lock delegation:

```bash
./target/release/human-money-postbox admin-keygen --out-key admin.key
# Add the printed admin_pubkey to [server] in config.toml and restart
./target/release/human-money-postbox activate-lock --url https://sync.example.org --sk-file admin.key
```

See [`config.example.toml`](config.example.toml) and [`docker/`](docker/) for custom production setups.

---

## Quick Start: PHP (Shared Hosting)

Upload the contents of `php/` (or export a pre-configured ZIP directly from **Settings → Own Sync Service** in [`human-money-app`](https://github.com/Human-Money-Project/human-money-app)) to any PHP ≥ 8.1 webspace with `ext-sodium` (`config.example.php` fails closed with HTTP `503` until `config.php` is configured). For local development or building the 7-file update archive:

```bash
./php/start-sync-server.sh
./scripts/build-php-release.sh
```

---

## Unified Integration Tests & Hoster Benchmark

Run the blackbox `curl` protocol suite against the Rust daemon, PHP, or both, plus the PHP concurrency/rollback/inode suite and shared-hoster measurement tool:

```bash
./tests/run.sh --target rust
./tests/run.sh --target both --allow-missing-php
./tests/test_php_locks.sh
./tests/measure_hoster.sh --url https://hoster.example/sync.php --admin-sk <64-hex-sk> --out report.md
```

Run Rust unit and integration tests:

```bash
cd rust && cargo test
```

## Ecosystem & License

Part of the [Human Money (HuMoCo)](https://github.com/Human-Money-Project) ecosystem alongside [`human-money-core`](https://github.com/Human-Money-Project/human-money-core), [`humoco-proto`](https://github.com/Human-Money-Project/humoco-proto), [`humoco-web-of-trust`](https://github.com/Human-Money-Project/humoco-web-of-trust), [`human-money-app`](https://github.com/Human-Money-Project/human-money-app), and [`human-money-node`](https://github.com/Human-Money-Project/human-money-node).

Licensed under the **Apache License 2.0** — see [`LICENSE`](LICENSE) for details.
