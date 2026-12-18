# Formal TLA+ Models for `human-money-postbox` Single-Server (`N = 1`) Sync-Locks (`v1.0`)

This directory contains the `v1.0` TLA+ specifications verifying the safety and liveness invariants of strictly single-server (`N = 1`), pubkey-pinned Sync-Locks (no committees, no rotation):

- [`SyncLocksLaw2.tla`](SyncLocksLaw2.tla) / [`SyncLocksLaw2.cfg`](SyncLocksLaw2.cfg) / [`SyncLocksLaw2_Live.cfg`](SyncLocksLaw2_Live.cfg): Law-2 model verifying Write-Once First-Write-Wins single-server locks (`HonestNoDoubleGreen`, `DoubleGreenImpliesEquivocationProof`, `RelocationPreservesWriteOnce`), branched descendant slots (`s2a`/`s2b`), B1 payload-bound causal signatures, retention coverage, honest-server storage invariants, domain relocation invariance, and 2-hop liveness.
- [`RestoreReconciliation.tla`](RestoreReconciliation.tla) / [`RestoreReconciliation.cfg`](RestoreReconciliation.cfg): Focused safety & liveness model for restored own `N = 1` L2 split change across `FullOwnChange`, `ConflictedSplit`, and `OfflineOnlySplit`, paired with `Empty` vs `Spent` next-slot states, proving `UnsafeSplitOrSpentNeverUnlocked`, `HonestUnspentSplitChangeEventuallyActive`, and `SpentNextEventuallyArchived`.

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
