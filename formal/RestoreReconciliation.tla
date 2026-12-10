------------------------ MODULE RestoreReconciliation ------------------------
\* Focused Liveness & Safety Specification for #7 (Restored Own L2 Split Change).
\*
\* Models all 8 restore cases across split coverage and next-slot spend state in a 3-server active committee (Q=2, N=3):
\*   - splitKind \in {"FullOwnChange", "PartialQuorumOwnChange", "ConflictedSplit", "OfflineOnlySplit"}
\*       where PartialQuorumOwnChange = 2/3 OwnChange + 1/3 NONE (>= Q=2, < N=3)
\*   - nextKind  \in {"AllEmpty", "SpentOnOne"}
\*       where SpentOnOne has "Spent" on 1 server (stale backup already spent on L2!)
\* When Law2_ReconcileWritesFinality = FALSE (old bug #7): `HonestUnspentSplitChangeEventuallyActive`
\* fails because `ReconcileHopEntry` verifies `FullOwnChange` without recording local finality.
\* When Law2_ReconcileWritesFinality = TRUE (fix): ONLY `FullOwnChange /\ AllEmpty` unlocks to `Active`,
\* `FullOwnChange /\ SpentOnOne` transitions safely to `Archived`, and `PartialQuorumOwnChange`,
\* `ConflictedSplit`, and `OfflineOnlySplit` never unlock.

EXTENDS Naturals, FiniteSets

CONSTANTS
    Law2_ReconcileWritesFinality \* TRUE = N/N match on hop len-1 records local finality (#7)

Servers == {"s1", "s2", "s3"}
N == 3

VARIABLES
    splitKind,      \* "FullOwnChange" | "PartialQuorumOwnChange" | "ConflictedSplit" | "OfflineOnlySplit"
    nextKind,       \* "AllEmpty" | "SpentOnOne"
    storeSplit,     \* [s \in Servers |-> "NONE" | "OwnChange" | "Conflict"]
    storeNext,      \* [s \in Servers |-> "NONE" | "Spent"]
    changeStatus,   \* "PendingReconciliation" | "Active" | "Quarantined" | "Archived"
    localFinalized, \* BOOLEAN: holder has l2_finalized_hops entry for split hop
    hopChecked      \* BOOLEAN: holder probed split hop across all N servers

vars == <<splitKind, nextKind, storeSplit, storeNext, changeStatus, localFinalized, hopChecked>>

AllSplitMatch ==
    Cardinality({s \in Servers : storeSplit[s] = "OwnChange"}) = N

AnySplitConflict ==
    \E s \in Servers : storeSplit[s] = "Conflict"

AllNextEmpty ==
    Cardinality({s \in Servers : storeNext[s] = "NONE"}) = N

Init ==
    /\ splitKind \in {"FullOwnChange", "PartialQuorumOwnChange", "ConflictedSplit", "OfflineOnlySplit"}
    /\ nextKind \in {"AllEmpty", "SpentOnOne"}
    /\ storeSplit = IF splitKind = "FullOwnChange"
                    THEN [s \in Servers |-> "OwnChange"]
                    ELSE IF splitKind = "PartialQuorumOwnChange"
                    THEN [s \in Servers |-> IF s = "s3" THEN "NONE" ELSE "OwnChange"]
                    ELSE IF splitKind = "ConflictedSplit"
                    THEN [s \in Servers |-> IF s = "s1" THEN "Conflict" ELSE "OwnChange"]
                    ELSE [s \in Servers |-> "NONE"]
    /\ storeNext = IF nextKind = "AllEmpty"
                   THEN [s \in Servers |-> "NONE"]
                   ELSE [s \in Servers |-> IF s = "s1" THEN "Spent" ELSE "NONE"]
    /\ changeStatus = "PendingReconciliation"
    /\ localFinalized = FALSE
    /\ hopChecked = FALSE

TypeOK ==
    /\ splitKind \in {"FullOwnChange", "PartialQuorumOwnChange", "ConflictedSplit", "OfflineOnlySplit"}
    /\ nextKind \in {"AllEmpty", "SpentOnOne"}
    /\ storeSplit \in [Servers -> {"NONE", "OwnChange", "Conflict"}]
    /\ storeNext \in [Servers -> {"NONE", "Spent"}]
    /\ changeStatus \in {"PendingReconciliation", "Active", "Quarantined", "Archived"}
    /\ localFinalized \in BOOLEAN
    /\ hopChecked \in BOOLEAN

ReconcileHopEntry ==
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
       ELSE \* Partial quorum (< N/N) or offline-only split (404): stay safely PendingReconciliation
            /\ hopChecked' = TRUE
            /\ UNCHANGED <<changeStatus, localFinalized>>
    /\ UNCHANGED <<splitKind, nextKind, storeSplit, storeNext>>

ReconcileNextSlotEmpty ==
    /\ changeStatus = "PendingReconciliation"
    /\ hopChecked
    /\ AllNextEmpty
    /\ localFinalized
    /\ changeStatus' = "Active"
    /\ UNCHANGED <<splitKind, nextKind, storeSplit, storeNext, localFinalized, hopChecked>>

ReconcileNextSlotSpent ==
    /\ changeStatus = "PendingReconciliation"
    /\ hopChecked
    /\ ~AllNextEmpty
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

\* Safety: Any split without full N/N match OR already spent on next slot NEVER unlocks to Active
UnsafeSplitOrSpentNeverUnlocked ==
    ((splitKind /= "FullOwnChange") \/ (nextKind /= "AllEmpty")) => (changeStatus /= "Active")

\* Liveness 1: Every honest unspent N/N-locked split change eventually unlocks after restore
HonestUnspentSplitChangeEventuallyActive ==
    (splitKind = "FullOwnChange" /\ nextKind = "AllEmpty") => <>(changeStatus = "Active")

\* Liveness 2: Honest N/N-locked split change already spent on next slot archives safely
SpentNextEventuallyArchived ==
    (splitKind = "FullOwnChange" /\ nextKind = "SpentOnOne") => <>(changeStatus = "Archived")

=============================================================================
