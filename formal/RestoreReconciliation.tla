------------------------ MODULE RestoreReconciliation ------------------------
\* Focused Liveness & Safety Specification for Restored Own N = 1 L2 Split Change.
\*
\* Models all 6 restore cases across single-server split coverage and next-slot spend state:
\*   - splitKind \in {"FullOwnChange", "ConflictedSplit", "OfflineOnlySplit"}
\*   - nextKind  \in {"Empty", "Spent"}
\* When Law2_ReconcileWritesFinality = FALSE: `HonestUnspentSplitChangeEventuallyActive`
\* fails because `ReconcileHopEntry` verifies `FullOwnChange` without recording local finality.
\* When Law2_ReconcileWritesFinality = TRUE: ONLY `FullOwnChange /\ Empty` unlocks to `Active`,
\* `FullOwnChange /\ Spent` transitions safely to `Archived`, and `ConflictedSplit` /
\* `OfflineOnlySplit` never unlock.

EXTENDS Naturals

CONSTANTS
    Law2_ReconcileWritesFinality \* TRUE = N = 1 match on hop len-1 records local finality

VARIABLES
    splitKind,      \* "FullOwnChange" | "ConflictedSplit" | "OfflineOnlySplit"
    nextKind,       \* "Empty" | "Spent"
    storeSplit,     \* "NONE" | "OwnChange" | "Conflict"
    storeNext,      \* "NONE" | "Spent"
    changeStatus,   \* "PendingReconciliation" | "Active" | "Quarantined" | "Archived"
    localFinalized, \* BOOLEAN: holder has l2_finalized_hops entry for split hop
    hopChecked      \* BOOLEAN: holder probed split hop on the pinned server

vars == <<splitKind, nextKind, storeSplit, storeNext, changeStatus, localFinalized, hopChecked>>

Init ==
    /\ splitKind \in {"FullOwnChange", "ConflictedSplit", "OfflineOnlySplit"}
    /\ nextKind \in {"Empty", "Spent"}
    /\ storeSplit = IF splitKind = "FullOwnChange"
                    THEN "OwnChange"
                    ELSE IF splitKind = "ConflictedSplit"
                    THEN "Conflict"
                    ELSE "NONE"
    /\ storeNext = IF nextKind = "Empty" THEN "NONE" ELSE "Spent"
    /\ changeStatus = "PendingReconciliation"
    /\ localFinalized = FALSE
    /\ hopChecked = FALSE

TypeOK ==
    /\ splitKind \in {"FullOwnChange", "ConflictedSplit", "OfflineOnlySplit"}
    /\ nextKind \in {"Empty", "Spent"}
    /\ storeSplit \in {"NONE", "OwnChange", "Conflict"}
    /\ storeNext \in {"NONE", "Spent"}
    /\ changeStatus \in {"PendingReconciliation", "Active", "Quarantined", "Archived"}
    /\ localFinalized \in BOOLEAN
    /\ hopChecked \in BOOLEAN

ReconcileHopEntry ==
    /\ changeStatus = "PendingReconciliation"
    /\ ~hopChecked
    /\ IF storeSplit = "Conflict"
       THEN /\ changeStatus' = "Quarantined"
            /\ hopChecked' = TRUE
            /\ UNCHANGED localFinalized
       ELSE IF storeSplit = "OwnChange"
       THEN /\ hopChecked' = TRUE
            /\ localFinalized' = IF Law2_ReconcileWritesFinality THEN TRUE ELSE localFinalized
            /\ UNCHANGED changeStatus
       ELSE \* OfflineOnlySplit (404): stay safely PendingReconciliation
            /\ hopChecked' = TRUE
            /\ UNCHANGED <<changeStatus, localFinalized>>
    /\ UNCHANGED <<splitKind, nextKind, storeSplit, storeNext>>

ReconcileNextSlotEmpty ==
    /\ changeStatus = "PendingReconciliation"
    /\ hopChecked
    /\ storeNext = "NONE"
    /\ localFinalized
    /\ changeStatus' = "Active"
    /\ UNCHANGED <<splitKind, nextKind, storeSplit, storeNext, localFinalized, hopChecked>>

ReconcileNextSlotSpent ==
    /\ changeStatus = "PendingReconciliation"
    /\ hopChecked
    /\ storeNext = "Spent"
    /\ localFinalized
    /\ changeStatus' = "Archived"
    /\ UNCHANGED <<splitKind, nextKind, storeSplit, storeNext, localFinalized, hopChecked>>

Done ==
    /\ (changeStatus /= "PendingReconciliation" \/ (hopChecked /\ ~localFinalized))
    /\ UNCHANGED vars

Next ==
    \/ ReconcileHopEntry
    \/ ReconcileNextSlotEmpty
    \/ ReconcileNextSlotSpent
    \/ Done

Spec ==
    Init
    /\ [][Next]_vars
    /\ WF_vars(ReconcileHopEntry)
    /\ WF_vars(ReconcileNextSlotEmpty)
    /\ WF_vars(ReconcileNextSlotSpent)

\* Safety: Any split without OwnChange OR already spent on next slot NEVER unlocks to Active
UnsafeSplitOrSpentNeverUnlocked ==
    ((splitKind /= "FullOwnChange") \/ (nextKind /= "Empty")) => (changeStatus /= "Active")

\* Liveness 1: Every honest unspent N=1-locked split change eventually unlocks after restore
HonestUnspentSplitChangeEventuallyActive ==
    (splitKind = "FullOwnChange" /\ nextKind = "Empty") => <>(changeStatus = "Active")

\* Liveness 2: Honest N=1-locked split change already spent on next slot archives safely
SpentNextEventuallyArchived ==
    (splitKind = "FullOwnChange" /\ nextKind = "Spent") => <>(changeStatus = "Archived")

=============================================================================
