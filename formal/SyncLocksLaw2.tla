---------------------------- MODULE SyncLocksLaw2 ----------------------------
\* Static-Committee Formal TLA+ Specification for Law 2 + B1 (v0.4.0).
\*
\* Verifies pure Write-Once First-Write-Wins static committees (N = 1..=5, no rotation):
\*   1. B1 (Wire-Format): CausalOutputProof::digest() signs SHA-256(encrypted_payload)
\*      (B1_CausalSigCoversPayload = TRUE), preventing third-party payload poisoning DoS.
\*   2. Full-Chain Green-Rule: Every unfinalized hop (s1, s2) passes Q-of-N AND
\*      MinTrusted = N - Q + 1 with exact deterministic entry_hash match.
\*   3. Retention Coverage: Models retentionOk explicitly in checkout.
\*   4. Per-Server Exclusion: A single Byzantine server emitting wrong quarter, forged
\*      target ConflictSeen, self-equivocation, or self-contradiction is excluded per-server
\*      without blocking honest Green.
\*   5. Non-Tautological Invariants & Adversarial Liveness: Checks real honest-server
\*      storage (storeS1, storeS2a) and proves an honest 2-hop voucher reaches Green even
\*      with active Byzantine server "c".

EXTENDS Naturals, FiniteSets

CONSTANTS
    Law2_CheckAllHopsGreen,      \* TRUE = never skip unconfirmed ancestor on simple QC
    Law2_CheckAncestorEntryHash, \* TRUE = verify exact deterministic entry_hash on every hop
    Law2_Tier1CausalConflict,    \* TRUE = Tier-1 causal check catches ConflictSeen even on Poison AEAD
    Law2_CheckRetention,         \* TRUE = enforce retention_covers on checkout
    B1_CausalSigCoversPayload,   \* TRUE = causal_sig binds SHA-256(encrypted_payload)
    Law2_PerServerExclusion,     \* TRUE = exclude misbehaving server per-server instead of global Red abort
    AllowCreatorTrust,           \* FALSE = stranger trust {"g1","g2"}; TRUE = trusts Byzantine "c" (boundary test)
    Scenario                     \* "AdversarialSafety" | "AdversarialLiveness"

\* Static 2-of-3 committee: {"c", "g1", "g2"} (Q=2, N=3, MinTrusted=2; "c" is Byzantine)
Servers == {"c", "g1", "g2"}
ByzServers == {"c"}
Q == 2
MinTrusted == 2

TrustedM1 == IF AllowCreatorTrust THEN {"c", "g1", "g2"} ELSE {"g1", "g2"}
TrustedM2 == {"g1", "g2"}

ValidS1A  == [tx |-> "Tx1A", payload |-> "Valid"]
PoisonS1A == [tx |-> "Tx1A", payload |-> "Poison"]
ValidS1B  == [tx |-> "Tx1B", payload |-> "Valid"]
PoisonS1B == [tx |-> "Tx1B", payload |-> "Poison"]

VARIABLES
    storeS1,           \* [s \in Servers -> SUBSET {ValidS1A, PoisonS1A, ValidS1B, PoisonS1B}] (at most 1 entry on honest servers)
    storeS2a,          \* [s \in Servers -> "NONE" | "Tx2A"]
    storeS2b,          \* [s \in Servers -> "NONE" | "Tx2B"]
    retentionOk,       \* BOOLEAN: whether manifest.retain_until_quarter covers init.deletable_at
    fwM1,              \* FirstWrite receipts held by M1: [server, slot, tx, payload]
    fwM2,              \* FirstWrite receipts held by M2
    rawConflictM1,     \* ConflictSeen returned by honest servers to M1
    rawConflictM2,     \* ConflictSeen returned by honest servers to M2
    clientConflictM1,  \* BOOLEAN: M1 cleanly closed checkout as Conflicted (Red)
    clientConflictM2,  \* BOOLEAN: M2 cleanly closed checkout as Conflicted (Red)
    greenM1,           \* "NONE" | "Hop1" | "Hop2"
    greenM2,           \* "NONE" | "Hop1" | "Hop2"
    byzFaultsM1        \* SUBSET {"WrongQuarter", "ForgedTargetConflict", "SelfEquivocation", "SelfContradiction"}

vars == <<
    storeS1, storeS2a, storeS2b, retentionOk,
    fwM1, fwM2, rawConflictM1, rawConflictM2,
    clientConflictM1, clientConflictM2,
    greenM1, greenM2, byzFaultsM1
>>

\* --- HELPERS ---

ExcludedM1 ==
    IF Law2_PerServerExclusion /\ byzFaultsM1 /= {}
    THEN {"c"} ELSE {}

HasSimpleQC_S1_ChildOnly(fwSet, tx) ==
    \E pl \in {"Valid", "Poison"} :
        Cardinality({r.server : r \in {x \in fwSet :
            x.slot = "s1" /\ x.tx = tx /\ x.payload = pl}}) >= Q

S1PassesGreen(fwSet, trustedSet, excludedSet, tx, checkHash) ==
    LET matching == IF checkHash
                    THEN {x \in fwSet : x.slot = "s1" /\ x.tx = tx /\ x.payload = "Valid"}
                    ELSE {x \in fwSet : x.slot = "s1" /\ x.tx = tx}
        srvs == {x.server : x \in matching} \ excludedSet
    IN  /\ Cardinality(srvs) >= Q
        /\ Cardinality(srvs \cap trustedSet) >= MinTrusted

TargetPassesGreen(fwSet, trustedSet, excludedSet, slot, tx) ==
    LET srvs == {x.server : x \in {r \in fwSet :
                    r.slot = slot /\ r.tx = tx /\ r.payload = "Valid"}} \ excludedSet
    IN  /\ Cardinality(srvs) >= Q
        /\ Cardinality(srvs \cap trustedSet) >= MinTrusted

HonestCanAcceptS2(s, parentTx) ==
    LET st == storeS1[s]
    IN  Cardinality(st) = 1 /\ \E e \in st : e.tx = parentTx

\* --- INIT ---

Init ==
    /\ storeS1 = [s \in Servers |-> {}]
    /\ storeS2a = [s \in Servers |-> "NONE"]
    /\ storeS2b = [s \in Servers |-> "NONE"]
    /\ retentionOk \in (IF Scenario = "AdversarialSafety" THEN {TRUE, FALSE} ELSE {TRUE})
    /\ fwM1 = {}
    /\ fwM2 = {}
    /\ rawConflictM1 = {}
    /\ rawConflictM2 = {}
    /\ clientConflictM1 = FALSE
    /\ clientConflictM2 = FALSE
    /\ greenM1 = "NONE"
    /\ greenM2 = "NONE"
    /\ byzFaultsM1 = {}

TypeOK ==
    /\ retentionOk \in BOOLEAN
    /\ clientConflictM1 \in BOOLEAN
    /\ clientConflictM2 \in BOOLEAN
    /\ greenM1 \in {"NONE", "Hop1", "Hop2"}
    /\ greenM2 \in {"NONE", "Hop1", "Hop2"}
    /\ byzFaultsM1 \subseteq {"WrongQuarter", "ForgedTargetConflict", "SelfEquivocation", "SelfContradiction"}

\* --- ADVERSARIAL ACTIONS ---

ThirdPartyPoisonS1(s) ==
    /\ ~B1_CausalSigCoversPayload
    /\ s \in Servers \ ByzServers
    /\ storeS1[s] = {}
    /\ storeS1' = [storeS1 EXCEPT ![s] = {PoisonS1A}]
    /\ UNCHANGED <<storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM2, byzFaultsM1>>

ByzMaliceM1(fault) ==
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ fault \notin byzFaultsM1
    /\ (Scenario = "AdversarialLiveness" \/ byzFaultsM1 = {})
    /\ byzFaultsM1' = byzFaultsM1 \cup {fault}
    /\ clientConflictM1' = IF ~Law2_PerServerExclusion THEN TRUE ELSE clientConflictM1
    /\ UNCHANGED <<storeS1, storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM2, greenM1, greenM2>>

MaliciousSenderPoisonS1(s, tx) ==
    /\ Scenario = "AdversarialSafety"
    /\ s \in Servers \ ByzServers
    /\ storeS1[s] = {}
    /\ LET entry == [tx |-> tx, payload |-> "Poison"]
       IN  storeS1' = [storeS1 EXCEPT ![s] = {entry}]
    /\ UNCHANGED <<storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, greenM2, byzFaultsM1>>

\* --- LOCK REQUESTS (Pure Write-Once Honest Servers, Arbitrary Byzantine "c") ---

LockS1_M1(s) ==
    /\ s \in Servers
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ ~(\E r \in fwM1 : r.server = s /\ r.slot = "s1")
    /\ IF s \in ByzServers
       THEN \E pl \in (IF Scenario = "AdversarialSafety" THEN {"Valid", "Poison"} ELSE {"Valid"}) :
                /\ fwM1' = fwM1 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> pl]}
                /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
       ELSE
            LET st == storeS1[s]
            IN  IF st = {}
                THEN /\ storeS1' = [storeS1 EXCEPT ![s] = {ValidS1A}]
                     /\ fwM1' = fwM1 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> "Valid"]}
                     /\ UNCHANGED <<rawConflictM1, clientConflictM1>>
                ELSE IF st = {ValidS1A}
                THEN /\ fwM1' = fwM1 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> "Valid"]}
                     /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
                ELSE IF st = {PoisonS1A}
                THEN \/ /\ ~Law2_CheckAncestorEntryHash
                        /\ fwM1' = fwM1 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1A", payload |-> "Poison"]}
                        /\ UNCHANGED <<storeS1, rawConflictM1, clientConflictM1>>
                     \/ /\ rawConflictM1' = rawConflictM1 \cup {[server |-> s, tx |-> "Tx1A", payload |-> "Poison"]}
                        /\ clientConflictM1' = IF B1_CausalSigCoversPayload /\ Law2_Tier1CausalConflict
                                               THEN TRUE ELSE clientConflictM1
                        /\ UNCHANGED <<storeS1, fwM1>>
                ELSE LET comp == CHOOSE x \in st : x /= ValidS1A
                     IN  /\ rawConflictM1' = rawConflictM1 \cup {[server |-> s, tx |-> comp.tx, payload |-> comp.payload]}
                         /\ clientConflictM1' = IF Law2_Tier1CausalConflict \/ comp.payload = "Valid"
                                                THEN TRUE ELSE clientConflictM1
                         /\ UNCHANGED <<storeS1, fwM1>>
    /\ UNCHANGED <<storeS2a, storeS2b, retentionOk, fwM2, rawConflictM2, clientConflictM2,
                   greenM1, greenM2, byzFaultsM1>>

LockS1_M2(s) ==
    /\ Scenario = "AdversarialSafety"
    /\ s \in Servers
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ ~(\E r \in fwM2 : r.server = s /\ r.slot = "s1")
    /\ IF s \in ByzServers
       THEN /\ fwM2' = fwM2 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]}
            /\ UNCHANGED <<storeS1, rawConflictM2, clientConflictM2>>
       ELSE
            LET st == storeS1[s]
            IN  IF st = {}
                THEN /\ storeS1' = [storeS1 EXCEPT ![s] = {ValidS1B}]
                     /\ fwM2' = fwM2 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]}
                     /\ UNCHANGED <<rawConflictM2, clientConflictM2>>
                ELSE IF st = {ValidS1B}
                THEN /\ fwM2' = fwM2 \cup {[server |-> s, slot |-> "s1", tx |-> "Tx1B", payload |-> "Valid"]}
                     /\ UNCHANGED <<storeS1, rawConflictM2, clientConflictM2>>
                ELSE LET comp == CHOOSE x \in st : x /= ValidS1B
                     IN  /\ rawConflictM2' = rawConflictM2 \cup {[server |-> s, tx |-> comp.tx, payload |-> comp.payload]}
                         /\ clientConflictM2' = IF Law2_Tier1CausalConflict \/ comp.payload = "Valid"
                                                THEN TRUE ELSE clientConflictM2
                         /\ UNCHANGED <<storeS1, fwM2>>
    /\ UNCHANGED <<storeS2a, storeS2b, retentionOk, fwM1, rawConflictM1, clientConflictM1,
                   greenM1, greenM2, byzFaultsM1>>

LockS2a_M1(s) ==
    /\ s \in Servers
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ ~(\E r \in fwM1 : r.server = s /\ r.slot = "s2a")
    /\ IF s \in ByzServers
       THEN /\ fwM1' = fwM1 \cup {[server |-> s, slot |-> "s2a", tx |-> "Tx2A", payload |-> "Valid"]}
            /\ UNCHANGED storeS2a
       ELSE /\ HonestCanAcceptS2(s, "Tx1A")
            /\ storeS2a[s] \in {"NONE", "Tx2A"}
            /\ storeS2a' = [storeS2a EXCEPT ![s] = "Tx2A"]
            /\ fwM1' = fwM1 \cup {[server |-> s, slot |-> "s2a", tx |-> "Tx2A", payload |-> "Valid"]}
    /\ UNCHANGED <<storeS1, storeS2b, retentionOk, fwM2, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultsM1>>

LockS2b_M2(s) ==
    /\ Scenario = "AdversarialSafety"
    /\ s \in Servers
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ ~(\E r \in fwM2 : r.server = s /\ r.slot = "s2b")
    /\ IF s \in ByzServers
       THEN /\ fwM2' = fwM2 \cup {[server |-> s, slot |-> "s2b", tx |-> "Tx2B", payload |-> "Valid"]}
            /\ UNCHANGED storeS2b
       ELSE /\ HonestCanAcceptS2(s, "Tx1B")
            /\ storeS2b[s] \in {"NONE", "Tx2B"}
            /\ storeS2b' = [storeS2b EXCEPT ![s] = "Tx2B"]
            /\ fwM2' = fwM2 \cup {[server |-> s, slot |-> "s2b", tx |-> "Tx2B", payload |-> "Valid"]}
    /\ UNCHANGED <<storeS1, storeS2a, retentionOk, fwM1, rawConflictM1, rawConflictM2,
                   clientConflictM1, clientConflictM2, greenM1, greenM2, byzFaultsM1>>

\* --- CHECKOUT EVALUATION ---

EvalM1_Hop1 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM1, TrustedM1, ExcludedM1, "s1", "Tx1A")
    /\ greenM1' = "Hop1"
    /\ UNCHANGED <<storeS1, storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM2, byzFaultsM1>>

EvalM1_Hop2 ==
    /\ greenM1 = "NONE"
    /\ ~clientConflictM1
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM1, TrustedM1, ExcludedM1, "s2a", "Tx2A")
    /\ IF Law2_CheckAllHopsGreen
       THEN S1PassesGreen(fwM1, TrustedM1, ExcludedM1, "Tx1A", Law2_CheckAncestorEntryHash)
       ELSE HasSimpleQC_S1_ChildOnly(fwM1, "Tx1A")
    /\ greenM1' = "Hop2"
    /\ UNCHANGED <<storeS1, storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM2, byzFaultsM1>>

EvalM2_Hop1 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM2, TrustedM2, {}, "s1", "Tx1B")
    /\ greenM2' = "Hop1"
    /\ UNCHANGED <<storeS1, storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, byzFaultsM1>>

EvalM2_Hop2 ==
    /\ Scenario = "AdversarialSafety"
    /\ greenM2 = "NONE"
    /\ ~clientConflictM2
    /\ (Law2_CheckRetention => retentionOk)
    /\ TargetPassesGreen(fwM2, TrustedM2, {}, "s2b", "Tx2B")
    /\ IF Law2_CheckAllHopsGreen
       THEN S1PassesGreen(fwM2, TrustedM2, {}, "Tx1B", Law2_CheckAncestorEntryHash)
       ELSE HasSimpleQC_S1_ChildOnly(fwM2, "Tx1B")
    /\ greenM2' = "Hop2"
    /\ UNCHANGED <<storeS1, storeS2a, storeS2b, retentionOk, fwM1, fwM2,
                   rawConflictM1, rawConflictM2, clientConflictM1, clientConflictM2,
                   greenM1, byzFaultsM1>>

\* --- NEXT & SPECS ---

Next ==
    \/ \E s \in Servers : ThirdPartyPoisonS1(s)
    \/ \E fault \in {"WrongQuarter", "ForgedTargetConflict", "SelfEquivocation", "SelfContradiction"} :
           ByzMaliceM1(fault)
    \/ \E s \in Servers, tx \in {"Tx1A", "Tx1B"} : MaliciousSenderPoisonS1(s, tx)
    \/ \E s \in Servers : LockS1_M1(s)
    \/ \E s \in Servers : LockS1_M2(s)
    \/ \E s \in Servers : LockS2a_M1(s)
    \/ \E s \in Servers : LockS2b_M2(s)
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
    /\ \A s \in Servers \ ByzServers : WF_vars(LockS1_M1(s))
    /\ \A s \in Servers \ ByzServers : WF_vars(LockS2a_M1(s))
    /\ WF_vars(EvalM1_Hop2)

\* --- SAFETY INVARIANTS ---

NoDoubleGreenAcrossBranches ==
    ~(greenM1 /= "NONE" /\ greenM2 /= "NONE")

GreenMatchesRealHonestStorage ==
    /\ (greenM1 /= "NONE") =>
           /\ retentionOk
           /\ \E s \in Servers \ ByzServers : ValidS1A \in storeS1[s]
           /\ (greenM1 = "Hop2") => (\E s \in Servers \ ByzServers : storeS2a[s] = "Tx2A")
    /\ (greenM2 /= "NONE") =>
           /\ retentionOk
           /\ \E s \in Servers \ ByzServers : ValidS1B \in storeS1[s]
           /\ (greenM2 = "Hop2") => (\E s \in Servers \ ByzServers : storeS2b[s] = "Tx2B")

HonestConflictAlwaysCaught ==
    /\ (rawConflictM1 /= {}) => clientConflictM1
    /\ (rawConflictM2 /= {}) => clientConflictM2

\* --- LIVENESS PROPERTY ---

HonestCheckoutEventuallyGreen == <>(greenM1 = "Hop2")

=============================================================================
