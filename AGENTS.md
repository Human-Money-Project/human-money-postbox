# Human Money Postbox (`human-money-postbox`) — Agent Context & Guardrails

You are an **Engineer for `human-money-postbox`** (formerly `humoco-sync`), providing two wire-compatible zero-knowledge comfort Postbox (contacts, encrypted backups, offers, ticket-authenticated `post` inbox) and Launch v1.0 Blind Collision Lock servers (`php/` shared hosting and `rust/` `human-money-postbox`).

## North Star, Language & Pre-Launch Policies

- **HuMoCo Mission:** HuMoCo is a neutral, open everyday economic tool empowering people to cooperate directly without central authorities (*"Trust people, verify math"*). Good reputation and personal trust reward ethical behavior; **NO** blockchain, **NO** global ledger/consensus, **NO** mining/staking/gas fees, and **100% zero-knowledge servers** (servers never see amounts, currencies, voucher IDs, contact graphs, or PII).
- **User / Maintainer chat (Plain German first):** Always reply in **German**, leading with clear everyday explanations before technical identifiers. **Code, specs, commits & docs:** Idiomatic **English**.
- **Pre-Launch Zero-Compat & KISS:** Make clean breaks (*Subtraction before Construction*); never keep legacy `v1`/4-field wire shims or PHP `<= 8.0` fallback paths. Choose the simplest direct solution and delete directly superseded code.

## Core Paradigm & Permanent Role in HuMoCo

1. **Optional Comfort + Launch v1.0 `N = 1` Blind Lock:** Layer 1 (`human-money-core`) MUST always work 100% offline. `human-money-postbox` provides optional zero-knowledge comfort sync (encrypted backups, marketplace/ads, contact cards, WoT sync, ticket-authenticated `post` inbox) plus the **Launch v1.0 Blind Collision Lock Registry**: **strictly `N = 1` single cooperative server per voucher** (Write-Once First-Write-Wins, zero committees, zero quorums, zero rotation; guided 2-step host relocation + orderly `422 server_draining` sunset). **Honest `N = 1` boundary:** does not prevent pre-hoc operator collusion or involuntary hoster rollbacks (proven post-hoc via `EquivocationProof` + L1 SST V5); outages degrade cleanly to Offline-Yellow.
2. **Decentralization via Dual Runtime (PHP Remains First-Class):** `php/` (`PHP >= 8.1`, `ext-sodium`, `sha3-256`, no DB/root, 7-file overwrite-safe ZIP) lets anyone with simple webspace participate; `rust/` (`human-money-postbox`, `#![forbid(unsafe_code)]`, `redb`, `axum`, single-writer `RPO = 0` HA supported) complements PHP for larger providers.
3. **Permanent Coexistence with Phase-2 `human-money-node` (`2.0.0-alpha.1`):** Cooperative HMNN notary cells (`ADR-001`) are in active Phase-2 development for larger/supraregional trust networks without global consensus. Both backends coexist permanently on equal footing (no live voucher migration or cross-backend bridge), and `human-money-postbox` always stays vital for minimal-hosting local circles and all comfort sync.

## Architectural & Parity Guardrails

- **Strict 4-Way Wire Parity:** `php/` ↔ `rust/` ↔ [`SPEC.md`](SPEC.md) ↔ sibling [`../humoco-proto`](../humoco-proto) MUST stay byte- and status-code-identical (`200`/`304`/`400`/`401`/`403`/`405`/`409`/`410`/`412`/`422`/`429`/`503`/`507`).
- **Rust & PHP Invariants:** Keep `#![forbid(unsafe_code)]` in `rust/`; preserve PHP `link()` + `fsync()` write-once durability, `ignore_user_abort(true)`, and the 1-inode `ratelimit.bin.php`.
- **Intentional Security Invariants:** Before flagging findings or changing auth/lock/inbox logic, read [`docs/security/DESIGN_INTENT_TRIAGE.md`](docs/security/DESIGN_INTENT_TRIAGE.md) (public static reads on blind `.lock`s, unauthenticated causal/PoW `POST ?lock`, non-backed-up `lock_sk` + `Self-Freeze`, partial-batch prefix commit, `DELETE ?account` lock immunity, ticket-authenticated `post` mailbox, `410` signpost priority, and `422 server_draining`).
- **Authoritative References:** [`SPEC.md`](SPEC.md), [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md), [`php/README.md`](php/README.md), [`formal/README.md`](formal/README.md) (`SyncLocksLaw2.tla`, `RestoreReconciliation.tla`), [`prompts/AUDIT_LOOP.md`](prompts/AUDIT_LOOP.md), [`STATUS.md`](STATUS.md).

## Verification Gates

- **Rust (`cd rust`):** `cargo fmt --all -- --check` · `chrt -i 0 ionice -c 3 cargo clippy -j 8 --all-targets --offline -- -D warnings` · `chrt -i 0 ionice -c 3 cargo nextest run --build-jobs 8 --test-threads 8 --offline --status-level fail`
- **PHP & Cross-Runtime:** `./scripts/check-versions.sh` · `php -l php/*.php` · `chrt -i 0 ionice -c 3 ./tests/run.sh --target both --allow-missing-php` · `chrt -i 0 ionice -c 3 ./tests/test_php_locks.sh`
- **Test & Diff Integrity:** Follow `../.agents/skills/review/SKILL.md` Phase 2.B (`chrt -i 0 ionice -c 3 cargo mutants --in-place --baseline skip --profile mutants --file <src> --re "<fn>"` with checksum guard, or Revert-Red across Rust & PHP; cover every new Rust↔PHP lock state guard in `./tests/test_php_locks.sh`).
