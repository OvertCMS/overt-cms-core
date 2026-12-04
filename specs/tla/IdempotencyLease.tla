-------------------------- MODULE IdempotencyLease --------------------------
(*
 * Formal specification of OvertCMS Core ExecuteIdempotent lease acquisition,
 * monotonic fencing tokens, lease expiration, heartbeat renewal/cancellation,
 * deterministic caching vs transient error release, and at-most-once commits.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,    \* e.g. {"w1", "w2"}
    Hashes,     \* e.g. {"h1", "h2"}
    MaxToken    \* e.g. 3

VARIABLES
    opStatus,      \* "none" | "in_progress" | "completed"
    ownerToken,    \* 0..MaxToken (0 when none)
    nextToken,     \* 1..(MaxToken+1)
    opHash,        \* Hashes \cup {"none"}
    cachedCode,    \* "none" | "201" | "400"
    leaseExpired,  \* BOOLEAN
    wState,        \* [Workers -> {"idle", "running", "aborted", "done"}]
    wToken,        \* [Workers -> 0..MaxToken]
    wHash,         \* [Workers -> Hashes \cup {"none"}]
    wResult,       \* [Workers -> {"none", "201", "400", "409_in_progress", "409_conflict", "500", "aborted"}]
    commitCount    \* Nat: exact count of committed mutations for this idempotency key

vars == <<opStatus, ownerToken, nextToken, opHash, cachedCode, leaseExpired,
          wState, wToken, wHash, wResult, commitCount>>

TypeOK ==
    /\ opStatus \in {"none", "in_progress", "completed"}
    /\ ownerToken \in 0..MaxToken
    /\ nextToken \in 1..(MaxToken + 1)
    /\ opHash \in Hashes \cup {"none"}
    /\ cachedCode \in {"none", "201", "400"}
    /\ leaseExpired \in BOOLEAN
    /\ wState \in [Workers -> {"idle", "running", "aborted", "done"}]
    /\ wToken \in [Workers -> 0..MaxToken]
    /\ wHash \in [Workers -> Hashes \cup {"none"}]
    /\ wResult \in [Workers -> {"none", "201", "400", "409_in_progress", "409_conflict", "500", "aborted"}]
    /\ commitCount \in Nat

Init ==
    /\ opStatus = "none"
    /\ ownerToken = 0
    /\ nextToken = 1
    /\ opHash = "none"
    /\ cachedCode = "none"
    /\ leaseExpired = FALSE
    /\ wState = [w \in Workers |-> "idle"]
    /\ wToken = [w \in Workers |-> 0]
    /\ wHash = [w \in Workers |-> "none"]
    /\ wResult = [w \in Workers |-> "none"]
    /\ commitCount = 0

\* Atomic Claim when key is absent or existing in_progress lease has expired.
ClaimKey(w, h) ==
    /\ wState[w] = "idle"
    /\ nextToken <= MaxToken
    /\ (opStatus = "none" \/ (opStatus = "in_progress" /\ leaseExpired))
    /\ opStatus' = "in_progress"
    /\ ownerToken' = nextToken
    /\ nextToken' = nextToken + 1
    /\ opHash' = h
    /\ leaseExpired' = FALSE
    /\ wState' = [wState EXCEPT ![w] = "running"]
    /\ wToken' = [wToken EXCEPT ![w] = nextToken]
    /\ wHash' = [wHash EXCEPT ![w] = h]
    /\ UNCHANGED <<cachedCode, wResult, commitCount>>

\* Request arrives while another worker holds a live in_progress lease.
ObserveInProgress(w, h) ==
    /\ wState[w] = "idle"
    /\ opStatus = "in_progress"
    /\ ~leaseExpired
    /\ wState' = [wState EXCEPT ![w] = "done"]
    /\ wHash' = [wHash EXCEPT ![w] = h]
    /\ wResult' = [wResult EXCEPT ![w] = IF h = opHash THEN "409_in_progress" ELSE "409_conflict"]
    /\ UNCHANGED <<opStatus, ownerToken, nextToken, opHash, cachedCode, leaseExpired,
                   wToken, commitCount>>

\* Request arrives after key is completed -> replay cached deterministic outcome or reject hash conflict.
ObserveCompleted(w, h) ==
    /\ wState[w] = "idle"
    /\ opStatus = "completed"
    /\ wState' = [wState EXCEPT ![w] = "done"]
    /\ wHash' = [wHash EXCEPT ![w] = h]
    /\ wResult' = [wResult EXCEPT ![w] = IF h = opHash THEN cachedCode ELSE "409_conflict"]
    /\ UNCHANGED <<opStatus, ownerToken, nextToken, opHash, cachedCode, leaseExpired,
                   wToken, commitCount>>

\* Clock passes lease TTL while an operation is still in_progress.
LeaseExpires ==
    /\ opStatus = "in_progress"
    /\ ~leaseExpired
    /\ leaseExpired' = TRUE
    /\ UNCHANGED <<opStatus, ownerToken, nextToken, opHash, cachedCode,
                   wState, wToken, wHash, wResult, commitCount>>

\* Heartbeat renewal succeeds iff fenced by ownerToken; otherwise cancels worker immediately.
RenewOrAbort(w) ==
    /\ wState[w] = "running"
    /\ IF opStatus = "in_progress" /\ ownerToken = wToken[w]
       THEN /\ leaseExpired' = FALSE
            /\ UNCHANGED <<opStatus, ownerToken, nextToken, opHash, cachedCode,
                           wState, wToken, wHash, wResult, commitCount>>
       ELSE /\ wState' = [wState EXCEPT ![w] = "aborted"]
            /\ wResult' = [wResult EXCEPT ![w] = "aborted"]
            /\ UNCHANGED <<opStatus, ownerToken, nextToken, opHash, cachedCode,
                           leaseExpired, wToken, wHash, commitCount>>

\* Fenced completion for deterministic 201 (mutation committed) or 400 (deterministic validation error).
CompleteFenced(w, code) ==
    /\ wState[w] = "running"
    /\ code \in {"201", "400"}
    /\ opStatus = "in_progress"
    /\ ownerToken = wToken[w]
    /\ ~leaseExpired
    /\ opStatus' = "completed"
    /\ cachedCode' = code
    /\ wState' = [wState EXCEPT ![w] = "done"]
    /\ wResult' = [wResult EXCEPT ![w] = code]
    /\ commitCount' = IF code = "201" THEN commitCount + 1 ELSE commitCount
    /\ UNCHANGED <<ownerToken, nextToken, opHash, leaseExpired, wToken, wHash>>

\* Transient 5xx/429/403 releases fenced claim without caching and without committing mutation.
ReleaseTransientFenced(w) ==
    /\ wState[w] = "running"
    /\ opStatus = "in_progress"
    /\ ownerToken = wToken[w]
    /\ opStatus' = "none"
    /\ ownerToken' = 0
    /\ opHash' = "none"
    /\ leaseExpired' = FALSE
    /\ wState' = [wState EXCEPT ![w] = "done"]
    /\ wResult' = [wResult EXCEPT ![w] = "500"]
    /\ UNCHANGED <<nextToken, cachedCode, wToken, wHash, commitCount>>

\* A worker whose lease was superseded cannot commit or delete the new owner's claim.
FencedOutAbort(w) ==
    /\ wState[w] = "running"
    /\ (opStatus # "in_progress" \/ ownerToken # wToken[w] \/ leaseExpired)
    /\ wState' = [wState EXCEPT ![w] = "aborted"]
    /\ wResult' = [wResult EXCEPT ![w] = "aborted"]
    /\ UNCHANGED <<opStatus, ownerToken, nextToken, opHash, cachedCode,
                   leaseExpired, wToken, wHash, commitCount>>

Next ==
    \/ LeaseExpires
    \/ \E w \in Workers :
        \/ \E h \in Hashes :
            \/ ClaimKey(w, h)
            \/ ObserveInProgress(w, h)
            \/ ObserveCompleted(w, h)
        \/ RenewOrAbort(w)
        \/ \E c \in {"201", "400"} : CompleteFenced(w, c)
        \/ ReleaseTransientFenced(w)
        \/ FencedOutAbort(w)

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

AtMostOnceCommit ==
    commitCount <= 1

TransientErrorsNeverCached ==
    (opStatus = "completed") => (cachedCode \in {"201", "400"})

CompletedSuccessMatchesSingleCommit ==
    (opStatus = "completed" /\ cachedCode = "201") => (commitCount = 1)

CompletedClientErrorNeverCommitted ==
    (opStatus = "completed" /\ cachedCode = "400") => (commitCount = 0)

SingleActiveLeaseOwner ==
    (opStatus = "in_progress") =>
        Cardinality({w \in Workers : wState[w] = "running" /\ wToken[w] = ownerToken}) <= 1
=============================================================================
