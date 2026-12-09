------------------------ MODULE RestoreReconciliation ------------------------
\* Focused Liveness & Safety Specification for #7 (Restored Own L2 Split Change).
\*
\* Models all three restore cases concurrently in a 3-server active committee:
\*   - "HonestSplit": honest split locked on N/N servers
\*   - "ConflictedSplit": one server holds a conflicting entry
\*   - "OfflineOnlySplit": split never uploaded to L2 (404 on hop len-1)
\* When Law2_ReconcileWritesFinality = FALSE (old bug #7): `HonestRestoredSplitChangeEventuallyActive`
\* fails because `ReconcileHopEntry` verifies `OwnChange` on N/N servers without recording local finality.
\* When Law2_ReconcileWritesFinality = TRUE (fix): `HonestSplit` unlocks to `Active`, while
\* `ConflictedSplit` and `OfflineOnlySplit` never unlock.

EXTENDS Naturals, FiniteSets

CONSTANTS
    Law2_ReconcileWritesFinality \* TRUE = N/N match on hop len-1 records local finality (#7)

Servers == {"s1", "s2", "s3"}
N == 3

VARIABLES
    splitKind,      \* "HonestSplit" | "ConflictedSplit" | "OfflineOnlySplit"
    storeSplit,     \* [s \in Servers |-> "NONE" | "OwnChange" | "Conflict"]
    storeNext,      \* [s \in Servers |-> "NONE" | "Spent"]
    restored,       \* BOOLEAN: holder restored backup (l2_finalized_hops lost)
    changeStatus,   \* "PendingReconciliation" | "Active" | "Quarantined"
    localFinalized, \* BOOLEAN: holder has l2_finalized_hops entry for split hop
    hopChecked      \* BOOLEAN: holder probed split hop across all N servers

vars == <<splitKind, storeSplit, storeNext, restored, changeStatus, localFinalized, hopChecked>>

AllSplitMatch ==
    Cardinality({s \in Servers : storeSplit[s] = "OwnChange"}) = N

AnySplitConflict ==
    \E s \in Servers : storeSplit[s] = "Conflict"

AllNextEmpty ==
    Cardinality({s \in Servers : storeNext[s] = "NONE"}) = N

Init ==
    /\ splitKind \in {"HonestSplit", "ConflictedSplit", "OfflineOnlySplit"}
    /\ storeSplit = IF splitKind = "HonestSplit"
                    THEN [s \in Servers |-> "OwnChange"]
                    ELSE IF splitKind = "ConflictedSplit"
                    THEN [s \in Servers |-> IF s = "s1" THEN "Conflict" ELSE "OwnChange"]
                    ELSE [s \in Servers |-> "NONE"]
    /\ storeNext = [s \in Servers |-> "NONE"]
    /\ restored = TRUE
    /\ changeStatus = "PendingReconciliation"
    /\ localFinalized = FALSE
    /\ hopChecked = FALSE

TypeOK ==
    /\ splitKind \in {"HonestSplit", "ConflictedSplit", "OfflineOnlySplit"}
    /\ storeSplit \in [Servers -> {"NONE", "OwnChange", "Conflict"}]
    /\ storeNext \in [Servers -> {"NONE", "Spent"}]
    /\ restored \in BOOLEAN
    /\ changeStatus \in {"PendingReconciliation", "Active", "Quarantined"}
    /\ localFinalized \in BOOLEAN
    /\ hopChecked \in BOOLEAN

ReconcileHopEntry ==
    /\ restored
    /\ changeStatus = "PendingReconciliation"
    /\ ~hopChecked
    /\ IF AnySplitConflict
       THEN /\ changeStatus' = "Quarantined"
            /\ hopChecked' = TRUE
            /\ UNCHANGED localFinalized
       ELSE IF AllSplitMatch
       THEN /\ hopChecked' = TRUE
            /\ localFinalized' = IF Law2_ReconcileWritesFinality THEN TRUE ELSE localFinalized
            /\ UNCHANGED changeStatus
       ELSE \* Offline-only split (404 on hop len-1): stay safely PendingReconciliation
            /\ hopChecked' = TRUE
            /\ UNCHANGED <<changeStatus, localFinalized>>
    /\ UNCHANGED <<splitKind, storeSplit, storeNext, restored>>

ReconcileNextSlotEmpty ==
    /\ restored
    /\ changeStatus = "PendingReconciliation"
    /\ hopChecked
    /\ AllNextEmpty
    /\ localFinalized
    /\ changeStatus' = "Active"
    /\ UNCHANGED <<splitKind, storeSplit, storeNext, restored, localFinalized, hopChecked>>

Done ==
    /\ changeStatus /= "PendingReconciliation" \/ (splitKind = "OfflineOnlySplit" /\ hopChecked)
    /\ UNCHANGED vars

Next ==
    \/ ReconcileHopEntry
    \/ ReconcileNextSlotEmpty
    \/ Done

Spec ==
    Init
    /\ [][Next]_vars
    /\ WF_vars(ReconcileHopEntry)
    /\ WF_vars(ReconcileNextSlotEmpty)

\* Safety: Conflicted or offline-unanchored split change is NEVER unlocked to Active
UnanchoredOrConflictedNeverUnlocked ==
    (splitKind \in {"ConflictedSplit", "OfflineOnlySplit"}) => (changeStatus /= "Active")

\* Liveness: Every honest N/N-locked split change eventually unlocks after restore
HonestRestoredSplitChangeEventuallyActive ==
    (splitKind = "HonestSplit") => <>(changeStatus = "Active")

=============================================================================
