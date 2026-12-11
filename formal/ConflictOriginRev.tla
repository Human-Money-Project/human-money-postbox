------------------------- MODULE ConflictOriginRev -------------------------
\* Standalone TLA+ model verifying Finding #3 (multi-generation conflict_origin_rev
\* order statistics, Stage 2b branch-group healing, and DualQcLocked threshold)
\* across all committee sizes (N, Q) with arbitrary snapshot subsets E (|E| >= Q)
\* and arbitrary Byzantine export lies.

EXTENDS Naturals, FiniteSets

CONSTANTS
    N,      \* Total servers in committee (3..5)
    Q,      \* Quorum threshold (2 * Q > N)
    FByz,   \* Number of Byzantine servers (1..ByzTol+1 for stress)
    Rule    \* "CurrentBuggy" | "NaiveIgnoreSingle" | "FixedOrderStat"

Servers == 1..N
Byz == IF FByz = 0 THEN {} ELSE 1..FByz
Honest == (FByz + 1)..N

ExportChoices == {"Empty", "SingleA", "SingleB", "Conflict1", "Conflict2", "DualQc"}

ByzTol == IF (2 * Q) > (N + 1) THEN (2 * Q - N - 1) ELSE 0
CrashTol == N - Q
FBoth == IF ByzTol < CrashTol THEN ByzTol ELSE CrashTol

Min2(a, b) == IF a < b THEN a ELSE b
Max2(a, b) == IF a > b THEN a ELSE b

\* Any non-Conflict1 export returns active_manifest.revision (= 2) via unwrap_or(2).
VoteOf(exp) == IF exp = "Conflict1" THEN 1 ELSE 2

OriginUnderRule(rule, expFn, E) ==
    LET M == Cardinality(E)
        cnt1 == Cardinality({s \in E : VoteOf(expFn[s]) = 1})
    IN  IF rule = "CurrentBuggy" THEN
            LET k == Max2(1, M - FBoth)
            IN  IF cnt1 >= k THEN 1 ELSE 2
        ELSE IF rule = "NaiveIgnoreSingle" THEN
            LET Econf == {s \in E : expFn[s] \in {"Conflict1", "Conflict2"}}
                Mc == Cardinality(Econf)
                cnt1c == Cardinality({s \in Econf : expFn[s] = "Conflict1"})
                kc == Max2(1, Mc - FBoth)
            IN  IF Econf = {} THEN 2 ELSE IF cnt1c >= kc THEN 1 ELSE 2
        ELSE \* "FixedOrderStat": k = Min(Q, Max(ByzTol + 1, M - ByzTol)) over ALL M snapshots
            LET k == Min2(Q, Max2(ByzTol + 1, M - ByzTol))
            IN  IF cnt1 >= k THEN 1 ELSE 2

InheritedDualQcUnderRule(rule, expFn, E) ==
    LET M == Cardinality(E)
        dualVotes == Cardinality({s \in E : expFn[s] = "DualQc"})
    IN  IF rule = "FixedOrderStat" THEN
            LET k == Min2(Q, Max2(ByzTol + 1, M - ByzTol))
            IN  dualVotes >= k
        ELSE
            dualVotes > FBoth

VARIABLES
    E,        \* Chosen Q-of-N snapshot subset (Cardinality(E) >= Q)
    byzLie1,  \* Arbitrary Byzantine lie map [Byz -> ExportChoices]
    byzLie2   \* Independent 2nd lie map for competing slot in PromotedBranch pair

vars == <<E, byzLie1, byzLie2>>

Init ==
    /\ E \in {S \in SUBSET Servers : Cardinality(S) >= Q}
    /\ byzLie1 \in [Byz -> ExportChoices]
    /\ byzLie2 \in [Byz -> ExportChoices]

\* Purely exhaustive combinatorial model (all choices explored in Init states)
Next == UNCHANGED vars

\* Export profiles across the 4 simultaneous Rev 2 -> Rev 3 slots:
\* 1. S_fresh: Honest servers hold Bob's Online-Green Rev-2 SingleB (no conflict).
ExpFresh == [s \in Servers |-> IF s \in Byz THEN byzLie1[s] ELSE "SingleB"]

\* 2. S_carried: Honest servers carry an unhealed Rev-1 Conflict(origin=1).
ExpCarried == [s \in Servers |-> IF s \in Byz THEN byzLie1[s] ELSE "Conflict1"]

\* 3. S_promoted_branch: Competing pair (slot_carol, slot_mallory) from Rev 1 conflict.
\*    Honest servers legally healed slot_carol in Rev 2 (SingleA), while slot_mallory
\*    stays in Conflict(origin=1).
ExpCarol == [s \in Servers |-> IF s \in Byz THEN byzLie1[s] ELSE "SingleA"]
ExpMallory == [s \in Servers |-> IF s \in Byz THEN byzLie2[s] ELSE "Conflict1"]

\* 4. S_clean_dualqc: Clean slot where honest servers hold SingleB (no DualQc).
ExpDualQc == [s \in Servers |-> IF s \in Byz THEN byzLie1[s] ELSE "SingleB"]

\* 5. S_carried_dualqc: Genuine DualQcLocked slot held by all honest servers.
ExpCarriedDualQc == [s \in Servers |-> IF s \in Byz THEN byzLie1[s] ELSE "DualQc"]

FreshOrigin == OriginUnderRule(Rule, ExpFresh, E)
CarriedOrigin == OriginUnderRule(Rule, ExpCarried, E)
CarolOrigin == OriginUnderRule(Rule, ExpCarol, E)
MalloryOrigin == OriginUnderRule(Rule, ExpMallory, E)
Stage2bCarolOrigin ==
    IF Rule = "FixedOrderStat"
    THEN Min2(CarolOrigin, MalloryOrigin)
    ELSE CarolOrigin
DualQcBrick == InheritedDualQcUnderRule(Rule, ExpDualQc, E)
CarriedDualQc == InheritedDualQcUnderRule(Rule, ExpCarriedDualQc, E)

\* --- SAFETY & HEALING INVARIANTS ---

\* 1. Safety: Retired/compromised Rev-1 keys can NEVER downgrade a fresh Rev-2 slot.
NoFreshRev2DowngradeSafety ==
    FreshOrigin = 2

\* 2. Healing Liveness: With all N snapshots submitted (and FByz <= Max2(ByzTol, CrashTol)),
\*    genuine carried Rev-1 conflicts preserve origin_rev = 1 so Rev-1 QCs stay valid.
CarriedRev1HealsWithFullCommittee ==
    (Cardinality(E) = N /\ FByz <= Max2(ByzTol, CrashTol)) => (CarriedOrigin = 1)

\* 3. Healing Liveness (#3 Stage 2b): When honest servers healed one branch via
\*    can_promote_single while the competing branch carries Conflict(origin=1),
\*    Stage 2b keeps branch_origin = 1 instead of un-healing/re-quarantining it.
PromotedBranchHeals ==
    (Cardinality(E) = N /\ FByz <= Max2(ByzTol, CrashTol)) => (Stage2bCarolOrigin = 1)

\* 4. Availability Safety: Fewer than Q Byzantine servers can NEVER brick a clean
\*    slot into DualQcLocked (whenever FByz <= Max2(ByzTol, CrashTol), across ALL M >= Q subsets).
NoByzDualQcBrick ==
    (FByz < Q /\ FByz <= Max2(ByzTol, CrashTol)) => ~DualQcBrick

\* 5. Equivocation-Lock Liveness (#10b): With all N snapshots submitted (and FByz <= Max2(ByzTol, CrashTol)),
\*    a genuine DualQcLocked slot held by all honest servers is always preserved across rotation.
DualQcPreservedWithFullCommittee ==
    (Cardinality(E) = N /\ FByz <= Max2(ByzTol, CrashTol)) => CarriedDualQc

=============================================================================
