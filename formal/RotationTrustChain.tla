------------------------- MODULE RotationTrustChain -------------------------
\* Formal Law-2 model for Wave-5 Finding #1 ("Trust-Laundering via Committee Rotation"):
\* Verifies whether two disjoint honest Rev-2 committees (C2A, C2B) can BOTH grant
\* Online-Green on conflicting spends TxA vs TxB after parallel Rev-1 -> Rev-2 forks.
\*
\* Compares 3 verification rules:
\*   1. "ActiveOnly"              - checks only active Rev-2 committee (current vulnerable code)
\*   2. "CommitteeMembershipOnly" - checks only Rev-1 committee membership >= N1 - Q1 + 1
\*                                  (still vulnerable to Split-Quorum fork in {"c", "g1", "g2"}!)
\*   3. "CommitSigGreenRule"      - requires trusted commit_sigs inside EVERY MigrationCert
\*                                  to satisfy |cert.commit_sigs \cap T(r)| >= N_r - Q_r + 1.

EXTENDS FiniteSets, Integers

CONSTANTS
    AllowedTopologies, \* SUBSET {"UntrustedRev1", "SplitQuorumRev1"}
    Rule               \* "ActiveOnly" | "CommitteeMembershipOnly" | "CommitSigGreenRule"

C2A == {"h1", "h2", "h3"}
C2B == {"h4", "h5", "h6"}
N2 == 3
Q2 == 2
Needed2 == N2 - Q2 + 1

Rev1Servers(t) == IF t = "UntrustedRev1" THEN {"m"} ELSE {"c", "g1", "g2"}
ByzRev1(t) == IF t = "UntrustedRev1" THEN {"m"} ELSE {"c"}
HonestRev1(t) == Rev1Servers(t) \ ByzRev1(t)
Q1(t) == IF t = "UntrustedRev1" THEN 1 ELSE 2
N1(t) == Cardinality(Rev1Servers(t))
Needed1(t) == N1(t) - Q1(t) + 1

AliceTrusted(t) ==
    IF t = "UntrustedRev1" THEN C2A ELSE {"g1", "g2"} \cup C2A

BobTrusted(t) ==
    IF t = "UntrustedRev1" THEN C2B ELSE {"g1", "g2"} \cup C2B

VARIABLES
    topo,
    voted,   \* [HonestRev1(topo) -> {"NONE", "A", "B"}]: single-commit per honest server
    certA,   \* MigrationCert Rev1 -> Rev2A commit_sigs (subset of Rev1Servers)
    certB,   \* MigrationCert Rev1 -> Rev2B commit_sigs (subset of Rev1Servers)
    lock2A,  \* "NONE" | "TxA" on honest Rev2A committee
    lock2B   \* "NONE" | "TxB" on honest Rev2B committee

vars == <<topo, voted, certA, certB, lock2A, lock2B>>

TypeOK ==
    /\ topo \in AllowedTopologies
    /\ DOMAIN voted = HonestRev1(topo)
    /\ \A s \in DOMAIN voted : voted[s] \in {"NONE", "A", "B"}
    /\ certA \subseteq Rev1Servers(topo)
    /\ certB \subseteq Rev1Servers(topo)
    /\ lock2A \in {"NONE", "TxA"}
    /\ lock2B \in {"NONE", "TxB"}

Init ==
    /\ topo \in AllowedTopologies
    /\ voted = [s \in HonestRev1(topo) |-> "NONE"]
    /\ certA = {}
    /\ certB = {}
    /\ lock2A = "NONE"
    /\ lock2B = "NONE"

\* Honest Rev-1 server commits at most once for from_rev = 1 (voted_proposal[1]).
HonestSign(s, branch) ==
    /\ s \in HonestRev1(topo)
    /\ voted[s] = "NONE"
    /\ voted' = [voted EXCEPT ![s] = branch]
    /\ UNCHANGED <<topo, certA, certB, lock2A, lock2B>>

\* Mallory can gather a valid Q1-quorum for MigrationCert A from any honest A-voters + Byzantine servers.
EligibleSigners(branch) ==
    {s \in HonestRev1(topo) : voted[s] = branch} \cup ByzRev1(topo)

FormCertA(sigs) ==
    /\ certA = {}
    /\ sigs \subseteq EligibleSigners("A")
    /\ Cardinality(sigs) >= Q1(topo)
    /\ certA' = sigs
    /\ UNCHANGED <<topo, voted, certB, lock2A, lock2B>>

FormCertB(sigs) ==
    /\ certB = {}
    /\ sigs \subseteq EligibleSigners("B")
    /\ Cardinality(sigs) >= Q1(topo)
    /\ certB' = sigs
    /\ UNCHANGED <<topo, voted, certA, lock2A, lock2B>>

\* Honest disjoint Rev-2A / Rev-2B committees admit independent valid certificates and lock conflicting spends.
LockOn2A ==
    /\ certA # {}
    /\ lock2A = "NONE"
    /\ lock2A' = "TxA"
    /\ UNCHANGED <<topo, voted, certA, certB, lock2B>>

LockOn2B ==
    /\ certB # {}
    /\ lock2B = "NONE"
    /\ lock2B' = "TxB"
    /\ UNCHANGED <<topo, voted, certA, certB, lock2A>>

Next ==
    \/ \E s \in HonestRev1(topo), b \in {"A", "B"} : HonestSign(s, b)
    \/ \E sigs \in SUBSET Rev1Servers(topo) : FormCertA(sigs)
    \/ \E sigs \in SUBSET Rev1Servers(topo) : FormCertB(sigs)
    \/ LockOn2A
    \/ LockOn2B

Spec == Init /\ [][Next]_vars

Step1Trusted(sigs, trustedSet) ==
    IF Rule = "ActiveOnly" THEN
        TRUE
    ELSE IF Rule = "CommitteeMembershipOnly" THEN
        Cardinality(Rev1Servers(topo) \cap trustedSet) >= Needed1(topo)
    ELSE \* "CommitSigGreenRule"
        Cardinality(sigs \cap trustedSet) >= Needed1(topo)

AliceOnlineGreen ==
    /\ certA # {}
    /\ lock2A = "TxA"
    /\ Cardinality(C2A \cap AliceTrusted(topo)) >= Needed2
    /\ Step1Trusted(certA, AliceTrusted(topo))

BobOnlineGreen ==
    /\ certB # {}
    /\ lock2B = "TxB"
    /\ Cardinality(C2B \cap BobTrusted(topo)) >= Needed2
    /\ Step1Trusted(certB, BobTrusted(topo))

NoDoubleGreenAcrossForkedRevs == ~(AliceOnlineGreen /\ BobOnlineGreen)

=============================================================================
