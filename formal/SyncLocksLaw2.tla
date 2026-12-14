---------------------------- MODULE SyncLocksLaw2 ----------------------------
\* Strictly Single-Server (N = 1) Formal TLA+ Specification for Law 2 + B1.
\*
\* Verifies pure Write-Once First-Write-Wins single-server Sync-Locks (no committees, no rotation):
\*   1. B1 (Wire-Format): CausalOutputProof::digest() signs SHA-256(encrypted_payload)
\*      (B1_CausalSigCoversPayload = TRUE), preventing third-party payload poisoning DoS.
\*   2. Full-Chain Green-Rule: Every unfinalized hop (s1, s2) passes N = 1 verification
\*      with exact deterministic entry_hash match and no server fault.
\*   3. Retention Coverage: Models retentionOk explicitly in checkout.
\*   4. Cryptographic Deterrence (EquivocationProof): Under Honest server mode, double-green is
\*      impossible; if a Byzantine server ever signs conflicting FirstWrite receipts on the same
\*      slot, DoubleGreenImpliesEquivocationProof guarantees an EquivocationProof exists.
\*   5. Domain Relocation Invariance: RelocateDomain (HUMOCO-LOCK-DELEGATE-V1) updates locatorEpoch
\*      without touching Write-Once storage or retentionOk, preserving safety and 2-hop liveness.

EXTENDS Naturals, FiniteSets

CONSTANTS
    Law2_CheckAllHopsGreen,      \* TRUE = never skip unconfirmed ancestor
    Law2_CheckAncestorEntryHash, \* TRUE = verify exact deterministic entry_hash on every hop
    Law2_Tier1CausalConflict,    \* TRUE = Tier-1 causal check catches ConflictSeen even on Poison AEAD
    Law2_CheckRetention,         \* TRUE = enforce retention_covers on checkout
    B1_CausalSigCoversPayload,   \* TRUE = causal_sig binds SHA-256(encrypted_payload)
    Scenario                     \* "AdversarialSafety" | "AdversarialLiveness"

ValidS1A  == [tx |-> "Tx1A", payload |-> "Valid"]
PoisonS1A == [tx |-> "Tx1A", payload |-> "Poison"]
ValidS1B  == [tx |-> "Tx1B", payload |-> "Valid"]
PoisonS1B == [tx |-> "Tx1B", payload |-> "Poison"]

VARIABLES
    serverMode,        \* "Honest" | "Byzantine"
    storeS1,           \* SUBSET {ValidS1A, PoisonS1A, ValidS1B, PoisonS1B} (at most 1 entry when Honest)
    storeS2a,          \* "NONE" | "Tx2A"
    storeS2b,          \* "NONE" | "Tx2B"
    retentionOk,       \* BOOLEAN: whether manifest.retain_until_quarter covers init.deletable_at
    locatorEpoch,      \* 1..2: models HUMOCO-LOCK-DELEGATE-V1 domain relocation preserving anchor_id & storage
    issuedReceipts,    \* Set of FirstWrite receipts signed by the pinned server: [slot, tx, payload]
    fwM1,              \* FirstWrite receipts held by M1: [slot, tx, payload]
    fwM2,              \* FirstWrite receipts held by M2
    rawConflictM1,     \* ConflictSeen returned by honest server to M1
    rawConflictM2,     \* ConflictSeen returned by honest server to M2
    clientConflictM1,  \* BOOLEAN: M1 cleanly closed checkout as Conflicted (Red)
    clientConflictM2,  \* BOOLEAN: M2 cleanly closed checkout as Conflicted (Red)
    greenM1,           \* "NONE" | "Hop1" | "Hop2"
    greenM2,           \* "NONE" | "Hop1" | "Hop2"
    byzFaultM1         \* "NONE" | "WrongQuarter" | "SelfContradiction"

vars == <<
    serverMode, storeS1, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
    fwM1, fwM2, rawConflictM1, rawConflictM2,
    clientConflictM1, clientConflictM2,
    greenM1, greenM2, byzFaultM1
>>

\* --- HELPERS ---

HasSimple_S1_ChildOnly(fwSet, tx) ==
    \E pl \in {"Valid", "Poison"} :
        \E r \in fwSet : r.slot = "s1" /\ r.tx = tx /\ r.payload = pl

S1PassesGreen(fwSet, tx, checkHash, fault) ==
    /\ fault = "NONE"
    /\ IF checkHash
       THEN \E r \in fwSet : r.slot = "s1" /\ r.tx = tx /\ r.payload = "Valid"
       ELSE \E r \in fwSet : r.slot = "s1" /\ r.tx = tx

TargetPassesGreen(fwSet, slot, tx, fault) ==
    /\ fault = "NONE"
    /\ \E r \in fwSet : r.slot = slot /\ r.tx = tx /\ r.payload = "Valid"

HonestCanAcceptS2(parentTx) ==
    Cardinality(storeS1) = 1 /\ \E e \in storeS1 : e.tx = parentTx

EquivocationProofExists ==
    \E r1, r2 \in issuedReceipts :
        r1.slot = r2.slot /\ (r1.tx /= r2.tx \/ r1.payload /= r2.payload)

\* --- INIT ---

Init ==
    /\ serverMode \in (IF Scenario = "AdversarialSafety" THEN {"Honest", "Byzantine"} ELSE {"Honest"})
    /\ storeS1 = {}
    /\ storeS2a = "NONE"
    /\ storeS2b = "NONE"
    /\ retentionOk \in (IF Scenario = "AdversarialSafety" THEN {TRUE, FALSE} ELSE {TRUE})
    /\ locatorEpoch = 1
    /\ issuedReceipts = {}
    /\ fwM1 = {}
    /\ fwM2 = {}
    /\ rawConflictM1 = {}
    /\ rawConflictM2 = {}
    /\ clientConflictM1 = FALSE
    /\ clientConflictM2 = FALSE
    /\ greenM1 = "NONE"
    /\ greenM2 = "NONE"
    /\ byzFaultM1 = "NONE"

TypeOK ==
    /\ serverMode \in {"Honest", "Byzantine"}
    /\ retentionOk \in BOOLEAN
    /\ locatorEpoch \in {1, 2}
    /\ clientConflictM1 \in BOOLEAN
    /\ clientConflictM2 \in BOOLEAN
    /\ greenM1 \in {"NONE", "Hop1", "Hop2"}
    /\ greenM2 \in {"NONE", "Hop1", "Hop2"}
    /\ byzFaultM1 \in {"NONE", "WrongQuarter", "SelfContradiction"}

\* --- ADVERSARIAL & RELOCATION ACTIONS ---

ThirdPartyPoisonS1 ==
    /\ ~B1_CausalSigCoversPayload
    /\ serverMode = "Honest"
    /\ storeS1 = {}
    /\ storeS1' = {PoisonS1A}
    /\ UNCHANGED <<serverMode, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultM1>>

ByzMaliceM1(fault) ==
    /\ serverMode = "Byzantine"
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ byzFaultM1 = "NONE"
    /\ fault \in {"WrongQuarter", "SelfContradiction"}
    /\ byzFaultM1' = fault
    /\ clientConflictM1' = IF fault = "SelfContradiction" THEN TRUE ELSE clientConflictM1
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM2, greenM1, greenM2>>

MaliciousSenderPoisonS1(tx) ==
    /\ Scenario = "AdversarialSafety"
    /\ serverMode = "Honest"
    /\ storeS1 = {}
    /\ storeS1' = {[tx |-> tx, payload |-> "Poison"]}
    /\ UNCHANGED <<serverMode, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultM1>>

RelocateDomain ==
    /\ locatorEpoch = 1
    /\ locatorEpoch' = 2
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, storeS2b, retentionOk, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultM1>>

\* --- LOCK REQUESTS (Pure Write-Once Honest Server, Arbitrary Byzantine Server) ---

LockS1_M1 ==
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ ~(\E r \in fwM1 : r.slot = "s1")
    /\ IF serverMode = "Byzantine"
       THEN \E pl \in (IF Scenario = "AdversarialSafety" THEN {"Valid", "Poison"} ELSE {"Valid"}) :
                LET r == [slot |-> "s1", tx |-> "Tx1A", payload |-> pl]
                IN  /\ fwM1' = fwM1 \cup {r}
                    /\ issuedReceipts' = issuedReceipts \cup {r}
                    /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
       ELSE
            IF storeS1 = {}
            THEN LET r == [slot |-> "s1", tx |-> "Tx1A", payload |-> "Valid"]
                 IN  /\ storeS1' = {ValidS1A}
                     /\ fwM1' = fwM1 \cup {r}
                     /\ issuedReceipts' = issuedReceipts \cup {r}
                     /\ UNCHANGED <<rawConflictM1, clientConflictM1>>
            ELSE IF storeS1 = {ValidS1A}
            THEN LET r == [slot |-> "s1", tx |-> "Tx1A", payload |-> "Valid"]
                 IN  /\ fwM1' = fwM1 \cup {r}
                     /\ issuedReceipts' = issuedReceipts \cup {r}
                     /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
            ELSE IF storeS1 = {PoisonS1A}
            THEN \/ /\ ~Law2_CheckAncestorEntryHash
                    /\ LET r == [slot |-> "s1", tx |-> "Tx1A", payload |-> "Poison"]
                       IN  /\ fwM1' = fwM1 \cup {r}
                           /\ issuedReceipts' = issuedReceipts \cup {r}
                           /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
                 \/ /\ rawConflictM1' = rawConflictM1 \cup {[tx |-> "Tx1A", payload |-> "Poison"]}
                    /\ clientConflictM1' = IF B1_CausalSigCoversPayload /\ Law2_Tier1CausalConflict
                                           THEN TRUE ELSE clientConflictM1
                    /\ UNCHANGED <<storeS1, fwM1, issuedReceipts>>
            ELSE LET comp == CHOOSE x \in storeS1 : x /= ValidS1A
                 IN  /\ rawConflictM1' = rawConflictM1 \cup {[tx |-> comp.tx, payload |-> comp.payload]}
                     /\ clientConflictM1' = IF Law2_Tier1CausalConflict \/ comp.payload = "Valid"
                                            THEN TRUE ELSE clientConflictM1
                     /\ UNCHANGED <<storeS1, fwM1, issuedReceipts>>
    /\ UNCHANGED <<serverMode, storeS2a, storeS2b, retentionOk, locatorEpoch, fwM2, rawConflictM2,
                   clientConflictM2, greenM1, greenM2, byzFaultM1>>

LockS1_M2 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ ~(\E r \in fwM2 : r.slot = "s1")
    /\ IF serverMode = "Byzantine"
       THEN LET r == [slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]
            IN  /\ fwM2' = fwM2 \cup {r}
                /\ issuedReceipts' = issuedReceipts \cup {r}
                /\ UNCHANGED <<storeS1, rawConflictM2, clientConflictM2>>
       ELSE
            IF storeS1 = {}
            THEN LET r == [slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]
                 IN  /\ storeS1' = {ValidS1B}
                     /\ fwM2' = fwM2 \cup {r}
                     /\ issuedReceipts' = issuedReceipts \cup {r}
                     /\ UNCHANGED <<rawConflictM2, clientConflictM2>>
            ELSE IF storeS1 = {ValidS1B}
            THEN LET r == [slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]
                 IN  /\ fwM2' = fwM2 \cup {r}
                     /\ issuedReceipts' = issuedReceipts \cup {r}
                     /\ UNCHANGED <<storeS1, rawConflictM2, clientConflictM2>>
            ELSE LET comp == CHOOSE x \in storeS1 : x /= ValidS1B
                 IN  /\ rawConflictM2' = rawConflictM2 \cup {[tx |-> comp.tx, payload |-> comp.payload]}
                     /\ clientConflictM2' = IF Law2_Tier1CausalConflict \/ comp.payload = "Valid"
                                            THEN TRUE ELSE clientConflictM2
                     /\ UNCHANGED <<storeS1, fwM2, issuedReceipts>>
    /\ UNCHANGED <<serverMode, storeS2a, storeS2b, retentionOk, locatorEpoch, fwM1, rawConflictM1,
                   clientConflictM1, greenM1, greenM2, byzFaultM1>>

LockS2a_M1 ==
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ ~(\E r \in fwM1 : r.slot = "s2a")
    /\ IF serverMode = "Byzantine"
       THEN LET r == [slot |-> "s2a", tx |-> "Tx2A", payload |-> "Valid"]
            IN  /\ fwM1' = fwM1 \cup {r}
                /\ issuedReceipts' = issuedReceipts \cup {r}
                /\ UNCHANGED storeS2a
       ELSE /\ HonestCanAcceptS2("Tx1A")
            /\ storeS2a \in {"NONE", "Tx2A"}
            /\ LET r == [slot |-> "s2a", tx |-> "Tx2A", payload |-> "Valid"]
               IN  /\ storeS2a' = "Tx2A"
                   /\ fwM1' = fwM1 \cup {r}
                   /\ issuedReceipts' = issuedReceipts \cup {r}
    /\ UNCHANGED <<serverMode, storeS1, storeS2b, retentionOk, locatorEpoch, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultM1>>

LockS2b_M2 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ ~(\E r \in fwM2 : r.slot = "s2b")
    /\ IF serverMode = "Byzantine"
       THEN LET r == [slot |-> "s2b", tx |-> "Tx2B", payload |-> "Valid"]
            IN  /\ fwM2' = fwM2 \cup {r}
                /\ issuedReceipts' = issuedReceipts \cup {r}
                /\ UNCHANGED storeS2b
       ELSE /\ HonestCanAcceptS2("Tx1B")
            /\ storeS2b \in {"NONE", "Tx2B"}
            /\ LET r == [slot |-> "s2b", tx |-> "Tx2B", payload |-> "Valid"]
               IN  /\ storeS2b' = "Tx2B"
                   /\ fwM2' = fwM2 \cup {r}
                   /\ issuedReceipts' = issuedReceipts \cup {r}
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, retentionOk, locatorEpoch, fwM1, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultM1>>

\* --- CHECKOUT EVALUATION ---

EvalM1_Hop1 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM1, "s1", "Tx1A", byzFaultM1)
    /\ greenM1' = "Hop1"
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM2, byzFaultM1>>

EvalM1_Hop2 ==
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM1, "s2a", "Tx2A", byzFaultM1)
    /\ IF Law2_CheckAllHopsGreen
       THEN S1PassesGreen(fwM1, "Tx1A", Law2_CheckAncestorEntryHash, byzFaultM1)
       ELSE HasSimple_S1_ChildOnly(fwM1, "Tx1A")
    /\ greenM1' = "Hop2"
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM2, byzFaultM1>>

EvalM2_Hop1 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM2, "s1", "Tx1B", "NONE")
    /\ greenM2' = "Hop1"
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, byzFaultM1>>

EvalM2_Hop2 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM2, "s2b", "Tx2B", "NONE")
    /\ IF Law2_CheckAllHopsGreen
       THEN S1PassesGreen(fwM2, "Tx1B", Law2_CheckAncestorEntryHash, "NONE")
       ELSE HasSimple_S1_ChildOnly(fwM2, "Tx1B")
    /\ greenM2' = "Hop2"
    /\ UNCHANGED <<serverMode, storeS1, storeS2a, storeS2b, retentionOk, locatorEpoch, issuedReceipts,
                   fwM1, fwM2, rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, byzFaultM1>>

\* --- NEXT & SPECS ---

Next ==
    \/ ThirdPartyPoisonS1
    \/ \E fault \in {"WrongQuarter", "SelfContradiction"} : ByzMaliceM1(fault)
    \/ \E tx \in {"Tx1A", "Tx1B"} : MaliciousSenderPoisonS1(tx)
    \/ RelocateDomain
    \/ LockS1_M1
    \/ LockS1_M2
    \/ LockS2a_M1
    \/ LockS2b_M2
    \/ EvalM1_Hop1
    \/ EvalM1_Hop2
    \/ EvalM2_Hop1
    \/ EvalM2_Hop2

Spec == Init /\ [][Next]_vars

AdvLiveNext ==
    \/ Next
    \/ UNCHANGED vars

AdvLiveSpec ==
    /\ Init
    /\ [][AdvLiveNext]_vars
    /\ WF_vars(LockS1_M1)
    /\ WF_vars(LockS2a_M1)
    /\ WF_vars(EvalM1_Hop2)

\* --- SAFETY INVARIANTS ---

HonestNoDoubleGreen ==
    (serverMode = "Honest") => ~(greenM1 /= "NONE" /\ greenM2 /= "NONE")

DoubleGreenImpliesEquivocationProof ==
    (greenM1 /= "NONE" /\ greenM2 /= "NONE") => EquivocationProofExists

GreenMatchesRealHonestStorage ==
    (serverMode = "Honest") => (
        /\ (greenM1 /= "NONE") =>
               /\ retentionOk
               /\ ValidS1A \in storeS1
               /\ (greenM1 = "Hop2") => (storeS2a = "Tx2A")
        /\ (greenM2 /= "NONE") =>
               /\ retentionOk
               /\ ValidS1B \in storeS1
               /\ (greenM2 = "Hop2") => (storeS2b = "Tx2B")
    )

HonestConflictAlwaysCaught ==
    (serverMode = "Honest") => (
        /\ (rawConflictM1 /= {}) => clientConflictM1
        /\ (rawConflictM2 /= {}) => clientConflictM2
    )

RelocationPreservesWriteOnce ==
    (serverMode = "Honest" /\ locatorEpoch = 2 /\ greenM1 /= "NONE") =>
        (ValidS1A \in storeS1 /\ retentionOk)

\* --- LIVENESS PROPERTY ---

HonestCheckoutEventuallyGreen == <>(greenM1 = "Hop2")

=============================================================================
