# Operator Guide — `human-money-postbox` (`N = 1` Cooperative Single-Server)

This guide is for local clubs, regional associations, mutual-aid circles, and community admins running a `human-money-postbox` server (PHP shared hosting or the Rust daemon) as a fixed single protection server (`N = 1`) for Human Money vouchers.

---

## 1. Always Back Up Lock Keys AND Lock Data Together

A voucher's protection is bound to your server's **`lock_pub` key** AND its **Write-Once lock history**:

- **PHP:** `<data_dir>/.lock_key.php`, `<data_dir>/locks/`, `<data_dir>/.locks_meta/`, and `<data_dir>/revocation.json`.
- **Rust (`human-money-postbox`):** your `db_path` (e.g. `./data/postbox.redb`, which stores both `SERVER_META["lock_key"]` and all lock buckets) together with `<data_dir>/`.

> [!CAUTION]
> **Never restore an outdated lock database backup while keeping the same `lock_pub`!**
> If your server already issued a `FirstWrite` receipt for slot `X` and you roll back to an older snapshot where slot `X` is empty:
> 1. Either the next client presenting its receipt triggers a permanent **`409 bucket_self_frozen`** on that bucket, **or**
> 2. If another spend arrives first, your server signs a second conflicting `FirstWrite` receipt for the same slot — which produces a cryptographic **`EquivocationProof`** and permanently bans your server across the Web of Trust (`ServerOffenderList`) even if you made an honest mistake.

Stop writes (`systemctl stop` or maintenance freeze) **before** taking or copying a lock-server backup.

---

## 2. Never Run Two Active Writers Simultaneously

- **One Writer Only:** Never run two active servers (Active-Active) or asynchronous failover replicas sharing the same `lock_pub` / `.lock_key.php` / `postbox.redb`.
- **High Availability (`RPO = 0`):** Multi-node HA behind one `lock_pub` is only safe with **strictly one active writer + synchronous replication (`RPO = 0`) and fencing/STONITH** before returning HTTP `200`.
- **Static Reads Can Scale Freely:** Immutable `.lock` files (`Cache-Control: immutable`) can safely be cached or mirrored by CDNs and read-only replicas.
- **Need Multi-Operator Fault Tolerance?** Short outages of an `N = 1` server simply fall back to **Offline-Yellow** in the app (vouchers remain spendable). True multi-operator / stranger-safe fault-tolerant cells belong to **Phase 2 (`human-money-node` / HMNN v2)**.

---

## 3. Guided 2-Step Server Move (New Domain or PHP → Rust)

Because `AnchorManifest` pins only your cryptographic keys (`admin_pub`, `lock_pub`) and never your URLs, you can move cleanly to a new domain or migrate from PHP to Rust **without breaking existing vouchers**:

### Step 1 — Freeze the Old Server (Safe Rollback Window)
1. In **Human Money App → Settings → Own Sync Service**, click **Start Move / Freeze Old Server** (this signs an immediate write-freeze `PUT ?revoke` on the old server; you do **not** need the new server online yet).
2. While Step 2 has not been triggered, you can safely abort and unfreeze the old server at any time.
3. Keep `post.ttl_days` in mind (**default 90 days**, configurable higher in `config.example.php` / `config.toml` if your members stay offline longer between server moves).

### Copy Data Safely
4. **Stop the server** (`systemctl stop human-money-postbox` on Rust, or keep the old PHP server frozen) **before** copying `<data_dir>` / `postbox.redb` (including `revocation.json` / `revocation` state, `.lock_key.php` or `SERVER_META["lock_key"]`, `locks/`, and pending `post` inbox messages) to the new host.
   *(If migrating PHP → Rust, import/migrate `<data_dir>` cleanly and preserve `admin_pubkey` + `lock_key`.)*
5. Configure the new server with the **new** `public_base_url`, same `data_dir` name, and `lock.enabled = true`. Because the copied state carries the active `revocation`, the new server boots **safely paused (`410`)** and cannot accept conflicting writes prematurely.

### Step 2 — Verify & Activate the New Server (Point of No Return)
6. In **Human Money App → Settings → Own Sync Service**, enter the new server URL and click **Verify & Activate New Server**. The app automatically:
   - Fetches `GET ?info` on the new URL and verifies `drop_pub == admin_pub` and **exact `lock_pub == old_lock_pub`** (preventing accidental activation of an empty/wrong backup),
   - Reads the real `read_url` from the new server,
   - Signs and uploads `PUT ?lock_delegate` (`HUMOCO-LOCK-DELEGATE-V1`) for the new `(write_url, read_url)`,
   - Clears the pause on the new server (`PUT ?revoke` with `clear: true` — **Point of No Return**), and
   - Updates the signed `replacement` signpost on the old server URL via `PUT ?revoke`.
7. **Decommission the Old Server Cleanly:**
   - Set `lock.enabled = false` (`'enabled' => false` in `config.php` / `enabled = false` in `config.toml`) on the **old** server. On PHP shared hosting, also delete `<data_dir>/.lock_key.php`; on Rust, leave the existing `postbox.redb` intact (startup intentionally enforces the Anti-Amnesia `lock_key` guard whenever lock buckets remain in `postbox.redb`).
   - Keep the old server online for **several weeks** (at least longer than `post.ttl_days` and typical member offline gaps): `POST ?lock` and `POST ?lock_ticket` on the retired old server still return `410 Gone` with the signed `SyncRevocationNotice` signpost so returning members automatically follow the move (`v1 -> v2 -> v3`) and pick up their copied inbox messages even after 20+ days offline, while existing static `.lock` files remain readable (`200`).

---

## 4. Lost Key vs. Stolen Key

| Incident | Impact | Required Action |
|---|---|---|
| **Server lost / `lock_sk` destroyed** (no backup, server gone) | Existing vouchers stay **100% spendable offline (Yellow)**; no new Online-Green confirmations on this server. | If you still hold `admin_sk`, publish a `SyncRevocationNotice` (`PUT ?revoke`) without a replacement (or pointing to a fresh server for comfort sync). Voucher creators can optionally issue fresh 1:1 replacement vouchers on a new server. |
| **`admin_sk` or `lock_sk` stolen / compromised** | Attacker with `lock_sk` could sign conflicting receipts (`EquivocationProof` permanently bans `lock_pub`), or with `admin_sk` could redirect locators (`HUMOCO-LOCK-DELEGATE-V1`). | Immediately revoke the compromised server (`PUT ?revoke` with `reason`, if `admin_sk` is intact) and warn community members via your out-of-band channels to distrust the compromised `admin_pub` / `lock_pub`. Do **not** reuse compromised keys. |

---

## 5. Retention Commitment & Group Dissolution

- **Mandatory Retention Window:** A lock server MUST keep committed lock buckets reachable until **`retain_until_quarter + 30 days`** (`SPEC.md` §6.3, enforced automatically by retention GC — `DELETE ?account` and user quotas never delete active lock buckets).
- **Never Delete Active Buckets Early:** Deleting lock data before `retain_until_quarter + 30 days` removes online double-spend protection (and triggers `Self-Freeze` if a client presents an existing receipt).
- **If Your Club / Circle Dissolves (Orderly Sunset Without Moving):**
  - Instead of an immediate `410` cutoff, you can put your server into **Orderly Sunset (`deprecating`)** mode via 1 click in **Human Money App → Settings → Own Sync Service** (which publishes `PUT ?revoke` with a future `effective_at` date, without a `replacement`):
    - **Safe minimum shutdown date:** `max_active_lock_quarter + 30 days` (reported automatically by `GET ?status` as `max_active_lock_quarter` / shown in the app; `0` active buckets means no lock retention waiting needed).
    - **During draining (`now < effective_at`):** New registrations (`POST /register`), new `GenesisTicket`s (`POST ?lock_ticket`), new lock buckets, and new `depth == 0` vouchers return HTTP `422 server_draining` (`410` for `/register`), while existing vouchers (`depth >= 1`) and regular sync/backups keep running smoothly so connected apps automatically migrate backups and sync away to other healthy services.
    - **Abort before shutdown:** As long as `now < effective_at`, you can cancel the scheduled shutdown with 1 click (`PUT ?revoke` with `clear: true`).
  - Alternatively, **hand over / migrate** the server (Section 3) to another trusted community host, or let voucher creators voluntarily exchange live vouchers **1:1** onto a new server. Existing vouchers remain safely spendable offline in the meantime.

---

## 6. Lock Ticket Spam Protection vs. Metadata Privacy (`allow_pow_tickets`)

- **Default (`allow_pow_tickets = false`, recommended for member/email-confirmed circles):** Creating a new lock bucket (`POST ?lock_ticket`) requires an authenticated member/registered account (`X-Drop-Pubkey`), giving stronger spam and storage protection than unauthenticated Proof-of-Work.
- **Transparent Privacy Boundary:** Because `?lock_ticket` carries the signed member pubkey, the server operator can correlate **which registered account** requested a new lock bucket ticket. Voucher amounts, balances, counterparties, and everyday `POST ?lock` spends remain completely blind (`SPEC.md` §6).
- **Public Open Mode (`allow_pow_tickets = true`):** Only enable this if your community accepts anonymous `ticket_pow_bits` (`<= 16`) requests instead of member/email admission and wants to avoid linking `?lock_ticket` to member accounts.

---

## 7. Email Delivery, Hardened `systemd` & DNS Deliverability

- **Prefer SMTP over `sendmail` on Linux VPS:** The hardened `human-money-postbox.service` sets `NoNewPrivileges=true` and `RestrictSUIDSGID=true`, which blocks setgid helpers such as Postfix's `postdrop`. Use either an external SMTP provider (`starttls`/`tls`) or a loopback-only send-only Postfix + OpenDKIM relay (`127.0.0.1:25`, `smtp_tls_mode = "plain"`).
- **Automated VPS helper:** On Debian/Ubuntu hosts with open outbound port `25` and no existing local MTA, run `sudo bash scripts/setup-mail-relay.sh --domain <your-domain>`.
- **Mandatory deliverability records:** Configure **SPF** (`v=spf1 ip4:<server-ip> -all`), **DKIM** (generated public TXT record), **DMARC** (`v=DMARC1; p=quarantine;`), and **PTR/rDNS** pointing `<server-ip>` back to `<your-domain>`.

---

## 8. Lock Activation (`/admin` Browser Setup & Headless CLI)

Clients refuse to use a postbox for online double-spend protection (`unverified`) unless `lock.delegation` is signed by the server's operator key (`admin_pub`) and matches the live `write_url` and `read_url`.

### Option A — One-Time Activation in `/admin` (No SSH Required)

If neither `server.admin_pubkey` (in `config.toml`) nor a delegation (in `postbox.redb`) exists yet, the **Sync-Lock Service** card in `/admin` shows a guided **2-step activation box** (DE/EN) with plain-language explanations:

1. **Generate & download locally:** Your browser generates an Ed25519 keypair via WebCrypto, downloads the 64-hex secret key backup (`.key`, compatible with `activate-lock --sk-file`), signs the 5-field `HUMOCO-LOCK-DELEGATE-V1` delegation locally, and self-verifies the signature. The secret key **never leaves your browser**.
2. **Confirm & activate:** After confirming you saved the backup file offline, `/admin` submits **only** the public key and signed delegation via a CSRF-protected `POST /admin/lock/bootstrap` form. The server atomically stores both once inside `postbox.redb` (`SERVER_META["bootstrapped_admin_pubkey"]` + `lock_delegation`) and permanently locks `/admin` against overwriting them.

> **Precedence:** If you ever set `server.admin_pubkey` in `config.toml` later, `config.toml` always takes precedence over the DB-bootstrapped key. Older browsers without WebCrypto Ed25519 automatically expand the CLI fallback below.

### Option B — Headless CLI Activation

> **Tip:** The interactive SSH installer ([`scripts/install.sh`](../scripts/install.sh)) automates all three steps below on new servers (`admin-keygen`, `config.toml`, `check-config`, and `activate-lock` once HTTPS is reachable).

If you prefer storing `admin_pubkey` directly in `config.toml` or operate a server without WebCrypto browser access, activate the delegation with the built-in CLI:

1. **Generate an operator keypair locally** (never place the secret key in `config.toml` or on an untrusted host):
   ```bash
   human-money-postbox admin-keygen --out-key admin.key
   ```
   The file is written with mode `0600` (on Unix) and refuses to overwrite existing files.
2. **Configure `admin_pubkey`** under `[server]` in `config.toml` (with `[lock] enabled = true`) and start or restart the server.
3. **Sign, upload, and verify the delegation** (reads the key from `--sk-file` or stdin — never passed as a CLI argument):
   ```bash
   human-money-postbox activate-lock --url https://sync.example.org --sk-file admin.key
   ```
   This fetches `GET ?info`, checks `drop_pub == admin_pub`, signs the 5-field `HUMOCO-LOCK-DELEGATE-V1` message with a strictly increasing `issued_at`, uploads it via signed `PUT ?lock_delegate`, and re-verifies the stored delegation via `GET ?info`.

Startup logs and the `/admin` Sync-Lock card both warn explicitly whenever `server.admin_pubkey` is empty, `lock.delegation` is missing, or stored delegation URLs no longer match `public_base_url` / `read_url`.

---

## 9. Verified Server Updates & Rollback Safety

- **No in-panel self-updater by design:** The running daemon stays locked down (`ProtectSystem=strict` / unprivileged container `USER humoco`) and never modifies its own executable or restarts itself.
- **Passive `/admin` update check:** By default (`[updates] enabled = true`), the server fetches the offline-signed `postbox-release-manifest.json` every 24 hours from GitHub Releases (with fallback to `https://manifest.menschlich-miteinander.org/postbox-release-manifest.json`) without sending any server identifiers or user data. `/admin` reads the cached result in 0 ms and shows a copyable SSH command; `security: true` releases trigger a high-contrast banner and a one-shot alert via `[notifications]`. Set `[updates] enabled = false` for offline or air-gapped networks.
- **1-command verified SSH update:** Servers installed with `install.sh` (from `v0.4.11` onward) ship with `/usr/local/sbin/human-money-postbox-update`:
  ```bash
  sudo human-money-postbox-update
  ```
  *(Older servers installed before `v0.4.11` can run `sudo bash scripts/install.sh --update` once to install `/usr/local/sbin/human-money-postbox-update` without touching `config.toml` or `postbox.redb`.)*
  - **Native Linux:** Verifies the Ed25519 manifest signature (`HUMOCO-POSTBOX-RELEASE-MANIFEST-V1\n`) and exact binary size + `SHA-256` using the *already-installed* binary (`verify-release`), runs `check-config --print-bind` BEFORE stopping the service, atomically swaps the binary, polls `/health`, and rolls back **only the binary** (`.prev`) if startup fails.
  - **Docker Compose:** Verifies the signed `@sha256:...` image digest via `verify-release --docker`, pulls that exact digest, validates `config.toml`, updates `docker-compose.yml`, checks container health via `docker inspect`, and rolls back `docker-compose.yml` on failure.
- **Lock DB safety:** Update rollbacks **never** touch or restore `postbox.redb` (see Section 1).
- **PHP Shared Hosting:** PHP has no web admin panel or self-updater. Update by extracting the overwrite-safe 7-file `human-money-postbox-php.zip` (built via `./scripts/build-php-release.sh` or exported from `human-money-app`) over your webspace — `config.php`, `.htaccess`, and `<data_dir>` stay untouched.
