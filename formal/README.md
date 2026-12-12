# Formal TLA+ Models for `humoco-sync` Static Lock Quorums (`v1.0`)

This directory contains the `v1.0` TLA+ specifications verifying the safety and liveness invariants of static, pubkey-pinned Sync-Lock committees (without rotation; see [`docs/plans/STATIC_SYNC_LOCKS_PLAN.md`](../../docs/plans/STATIC_SYNC_LOCKS_PLAN.md)):

- [`SyncLocksLaw2.tla`](SyncLocksLaw2.tla) / [`SyncLocksLaw2.cfg`](SyncLocksLaw2.cfg) / [`SyncLocksLaw2_Live.cfg`](SyncLocksLaw2_Live.cfg): Law-2 model verifying static Write-Once First-Write-Wins committees (2-of-3 with a Byzantine server, including per-server exclusion on wrong quarter, forged target `ConflictSeen`, self-equivocation, and self-contradiction under `Law2_PerServerExclusion`), branched descendant slots (`s2a`/`s2b`), B1 payload-bound causal signatures, retention coverage, non-tautological honest-server storage invariants, and adversarial 2-hop liveness.
- [`RestoreReconciliation.tla`](RestoreReconciliation.tla) / [`RestoreReconciliation.cfg`](RestoreReconciliation.cfg): Focused safety & liveness model for restored own L2 split change across `FullOwnChange`, `PartialQuorumOwnChange` (`2/3 < N/N`), `ConflictedSplit`, and `OfflineOnlySplit`, paired with `AllEmpty` vs `SpentOnOne` next-slot states, proving `UnsafeSplitOrSpentNeverUnlocked`, `HonestUnspentSplitChangeEventuallyActive`, and `SpentNextEventuallyArchived`.

## Running TLC

Requires Java (OpenJDK 11+) and [`tla2tools.jar`](https://github.com/tlaplus/tlaplus/releases):

```bash
curl -fL -o target/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar

# Safety invariants (-deadlock: terminal states after checkouts finish are expected)
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law2 -config SyncLocksLaw2.cfg SyncLocksLaw2.tla

# Adversarial liveness & restore checks (temporal PROPERTIES checked; omit -deadlock)
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -metadir target/tlc-law2-live -config SyncLocksLaw2_Live.cfg SyncLocksLaw2.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -metadir target/tlc-restore -config RestoreReconciliation.cfg RestoreReconciliation.tla

rm -rf target/tlc-law* target/tlc-restore target/tla2tools.jar
```
