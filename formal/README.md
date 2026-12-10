# Formal TLA+ Models for `humoco-sync` Lock Quorums & Rotation (`v1.0`)

This directory contains the hardened `v1.0` TLA+ specifications verifying the safety and liveness invariants defined in [`docs/plans/CORE_STABILITY_SPEC.md`](../../docs/plans/CORE_STABILITY_SPEC.md) (building on the historical Phase V3 origin in [`docs/plans/archive/SYNC_LOCKS_UMSETZUNGSPLAN.md`](../../docs/plans/archive/SYNC_LOCKS_UMSETZUNGSPLAN.md)):

- [`SyncLocksLaw2.tla`](SyncLocksLaw2.tla) / [`SyncLocksLaw2.cfg`](SyncLocksLaw2.cfg) / [`SyncLocksLaw2_Live.cfg`](SyncLocksLaw2_Live.cfg): Hardened Law-2 model verifying 2-of-3 committees with a Byzantine Creator server (including per-server exclusion on wrong quarter, forged target `ConflictSeen`, self-equivocation, and self-contradiction under `Law2_PerServerExclusion`), arbitrary `Q`-of-`N` rotation snapshots (including lying Byzantine snapshots), branched descendant slots (`s2a`/`s2b`), B1 payload-bound causal signatures, B2 active-revision checks, retention coverage, non-tautological honest-server storage invariants (`54,737,212` states / `13,278,000` distinct = 0 errors), and adversarial 2-hop liveness (`751,377` states / `177,984` distinct = 0 errors). *(Client-side `#5` Pool-1/Pool-2 revision scoping is verified separately by Revert-Red integration tests `wave3_f5a`/`wave3_f5b` in `human-money-core`.)*
- [`RestoreReconciliation.tla`](RestoreReconciliation.tla) / [`RestoreReconciliation.cfg`](RestoreReconciliation.cfg): Focused safety & liveness model for `#7` (restored own L2 split change across `FullOwnChange`, `PartialQuorumOwnChange` `2/3 < N/N`, `ConflictedSplit`, and `OfflineOnlySplit`, paired with `AllEmpty` vs `SpentOnOne` next-slot states), proving `UnsafeSplitOrSpentNeverUnlocked`, `HonestUnspentSplitChangeEventuallyActive`, and `SpentNextEventuallyArchived` (`28` states / `18` distinct = 0 errors; calibrated liveness failure at `Law2_ReconcileWritesFinality = FALSE`).
- [`RotationLaw3.tla`](RotationLaw3.tla) / [`RotationLaw3.cfg`](RotationLaw3.cfg) / [`RotationLaw3_LiveTakeover.cfg`](RotationLaw3_LiveTakeover.cfg) / [`RotationLaw3_LiveShrink.cfg`](RotationLaw3_LiveShrink.cfg) / [`RotationLaw3_LiveCosignedDeadShrink.cfg`](RotationLaw3_LiveCosignedDeadShrink.cfg) / [`RotationLaw3_LiveB3TwoStep.cfg`](RotationLaw3_LiveB3TwoStep.cfg): Hardened Law-3 model verifying simplified Creator + active-Cosigner rotation without `HolderStandby`/pre-declared `successors`, quantifying over generic proposals across all roles, a Byzantine old server, multi-round vetoes (with `#10b` active-cosigner veto guard and `Law3_RejectCosignerSelfVeto` rejecting co-signer self-veto), and proving liveness for 30-day takeover, dead Cosigner shrinking (both un-signed and co-signed without self-veto), and 2-step B3 recovery.
- [`ConflictOriginRev.tla`](ConflictOriginRev.tla) / [`ConflictOriginRev_3_2.cfg`](ConflictOriginRev_3_2.cfg) / [`ConflictOriginRev_4_3.cfg`](ConflictOriginRev_4_3.cfg) / [`ConflictOriginRev_5_3.cfg`](ConflictOriginRev_5_3.cfg) / [`ConflictOriginRev_5_4.cfg`](ConflictOriginRev_5_4.cfg): Exhaustive combinatorial model for `#3` (`resolve_import_union` multi-generation `conflict_origin_rev` order statistics, Stage 2b branch-group healing, and `DualQcLocked` threshold) across `(3,2)`, `(4,3)`, `(5,3)`, and `(5,4)` committees — proving both safety against Byzantine Rev-2 downgrades / `DualQcLocked` bricks and liveness for honest carried/healed Rev-1 conflicts.
- [`RotationTrustChain.tla`](RotationTrustChain.tla) / [`RotationTrustChain.cfg`](RotationTrustChain.cfg) / [`RotationTrustChain_CalibActiveOnly.cfg`](RotationTrustChain_CalibActiveOnly.cfg) / [`RotationTrustChain_CalibMembershipOnly.cfg`](RotationTrustChain_CalibMembershipOnly.cfg): Focused Law-2 model for Wave-5 `#1` ("Trust-Laundering via Committee Rotation"), proving `NoDoubleGreenAcrossForkedRevs` across `UntrustedRev1` (`{"m"}`) and `SplitQuorumRev1` (`{"c","g1","g2"}`) (`90` states / `58` distinct = 0 errors under `CommitSigGreenRule`, while both calibrated counterexamples `ActiveOnly` and `CommitteeMembershipOnly` cleanly fail).

*(Note: The superseded Nov-2026 Phase V3 models `SyncLocks.tla` / `Rotation.tla`, including the `N=4, Q=3` `DurableIntent` post-checkout completion model, were removed in `176a9fd` and remain preserved in Git history at `176a9fd~1`.)*

## Running TLC

Requires Java (OpenJDK 11+) and [`tla2tools.jar`](https://github.com/tlaplus/tlaplus/releases):

```bash
curl -fL -o target/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar

# Safety invariants (-deadlock: terminal states after checkouts/rotation finish are expected)
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law2 -config SyncLocksLaw2.cfg SyncLocksLaw2.tla

# Adversarial & rotation liveness / restore checks (temporal PROPERTIES checked; omit -deadlock)
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -metadir target/tlc-law2-live -config SyncLocksLaw2_Live.cfg SyncLocksLaw2.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -metadir target/tlc-restore -config RestoreReconciliation.cfg RestoreReconciliation.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law3 -config RotationLaw3.cfg RotationLaw3.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law3-takeover -config RotationLaw3_LiveTakeover.cfg RotationLaw3.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law3-shrink -config RotationLaw3_LiveShrink.cfg RotationLaw3.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law3-cosign -config RotationLaw3_LiveCosignedDeadShrink.cfg RotationLaw3.tla
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-law3-b3 -config RotationLaw3_LiveB3TwoStep.cfg RotationLaw3.tla
for c in ConflictOriginRev_3_2.cfg ConflictOriginRev_4_3.cfg ConflictOriginRev_5_3.cfg ConflictOriginRev_5_4.cfg; do
  java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-origin -config "$c" ConflictOriginRev.tla
done
java -XX:+UseParallelGC -cp target/tla2tools.jar tlc2.TLC -workers auto -deadlock -metadir target/tlc-rot-trust -config RotationTrustChain.cfg RotationTrustChain.tla

rm -rf target/tlc-law* target/tlc-origin target/tlc-rot-trust target/tla2tools.jar
```
