------------------------- MODULE AuthSessionFamily -------------------------
(*
 * Formal specification of OvertCMS Core authentication invariants:
 * - Operator setup token bootstrap (OVERTCMS_SETUP_TOKEN)
 * - Per-project CMS seat caps & pending invite reservations (OVERTCMS_MAX_USERS)
 * - Last active owner protection
 * - Refresh-token rotation family & replay revocation
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Users,      \* e.g. {"u1", "u2", "u3"}
    MaxUsers,   \* e.g. 2
    MaxGen      \* max refresh token generation, e.g. 3

VARIABLES
    initialized,          \* BOOLEAN
    setupTokenConfigured, \* BOOLEAN
    userStatus,           \* [Users -> {"none", "active", "disabled"}]
    userRole,             \* [Users -> {"owner", "editor"}]
    pendingInvite,        \* [Users -> BOOLEAN]
    familyRevoked,        \* BOOLEAN
    currentGen,           \* 0..MaxGen
    validTokens,          \* SUBSET (1..MaxGen)
    usedTokens            \* SUBSET (1..MaxGen)

vars == <<initialized, setupTokenConfigured, userStatus, userRole, pendingInvite,
          familyRevoked, currentGen, validTokens, usedTokens>>

ActiveUsers == {u \in Users : userStatus[u] = "active"}
ActiveOwners == {u \in Users : userStatus[u] = "active" /\ userRole[u] = "owner"}
PendingInvites == {u \in Users : pendingInvite[u]}

TypeOK ==
    /\ initialized \in BOOLEAN
    /\ setupTokenConfigured \in BOOLEAN
    /\ userStatus \in [Users -> {"none", "active", "disabled"}]
    /\ userRole \in [Users -> {"owner", "editor"}]
    /\ pendingInvite \in [Users -> BOOLEAN]
    /\ familyRevoked \in BOOLEAN
    /\ currentGen \in 0..MaxGen
    /\ validTokens \subseteq (1..MaxGen)
    /\ usedTokens \subseteq (1..MaxGen)

Init ==
    /\ initialized = FALSE
    /\ setupTokenConfigured \in BOOLEAN
    /\ userStatus = [u \in Users |-> "none"]
    /\ userRole = [u \in Users |-> "editor"]
    /\ pendingInvite = [u \in Users |-> FALSE]
    /\ familyRevoked = FALSE
    /\ currentGen = 0
    /\ validTokens = {}
    /\ usedTokens = {}

SetupOwner(u) ==
    /\ ~initialized
    /\ setupTokenConfigured
    /\ initialized' = TRUE
    /\ userStatus' = [userStatus EXCEPT ![u] = "active"]
    /\ userRole' = [userRole EXCEPT ![u] = "owner"]
    /\ currentGen' = 1
    /\ validTokens' = {1}
    /\ usedTokens' = {}
    /\ familyRevoked' = FALSE
    /\ UNCHANGED <<setupTokenConfigured, pendingInvite>>

CreateInvite(u, role) ==
    /\ initialized
    /\ userStatus[u] = "none"
    /\ ~pendingInvite[u]
    /\ Cardinality(ActiveUsers) + Cardinality(PendingInvites) < MaxUsers
    /\ pendingInvite' = [pendingInvite EXCEPT ![u] = TRUE]
    /\ userRole' = [userRole EXCEPT ![u] = role]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, familyRevoked,
                   currentGen, validTokens, usedTokens>>

RevokeInvite(u) ==
    /\ pendingInvite[u]
    /\ pendingInvite' = [pendingInvite EXCEPT ![u] = FALSE]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, userRole,
                   familyRevoked, currentGen, validTokens, usedTokens>>

AcceptInvite(u) ==
    /\ initialized
    /\ pendingInvite[u]
    /\ userStatus[u] = "none"
    /\ Cardinality(ActiveUsers) < MaxUsers
    /\ pendingInvite' = [pendingInvite EXCEPT ![u] = FALSE]
    /\ userStatus' = [userStatus EXCEPT ![u] = "active"]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userRole, familyRevoked,
                   currentGen, validTokens, usedTokens>>

\* OIDC auto-provisioning excludes self's pending invite (if invited) and enforces active+pending < MaxUsers.
OIDCAutoProvision(u) ==
    /\ initialized
    /\ userStatus[u] = "none"
    /\ Cardinality(ActiveUsers) + Cardinality(PendingInvites \ {u}) < MaxUsers
    /\ userStatus' = [userStatus EXCEPT ![u] = "active"]
    /\ pendingInvite' = [pendingInvite EXCEPT ![u] = FALSE]
    /\ userRole' = [userRole EXCEPT ![u] = "editor"]
    /\ UNCHANGED <<initialized, setupTokenConfigured, familyRevoked,
                   currentGen, validTokens, usedTokens>>

DisableUser(u) ==
    /\ initialized
    /\ userStatus[u] = "active"
    /\ (userRole[u] = "owner") => (Cardinality(ActiveOwners) > 1)
    /\ userStatus' = [userStatus EXCEPT ![u] = "disabled"]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userRole, pendingInvite,
                   familyRevoked, currentGen, validTokens, usedTokens>>

EnableUser(u) ==
    /\ initialized
    /\ userStatus[u] = "disabled"
    /\ Cardinality(ActiveUsers) + Cardinality(PendingInvites) < MaxUsers
    /\ userStatus' = [userStatus EXCEPT ![u] = "active"]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userRole, pendingInvite,
                   familyRevoked, currentGen, validTokens, usedTokens>>

PromoteToOwner(u) ==
    /\ initialized
    /\ userStatus[u] = "active"
    /\ userRole[u] = "editor"
    /\ userRole' = [userRole EXCEPT ![u] = "owner"]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, pendingInvite,
                   familyRevoked, currentGen, validTokens, usedTokens>>

DemoteOwner(u) ==
    /\ initialized
    /\ userStatus[u] = "active"
    /\ userRole[u] = "owner"
    /\ Cardinality(ActiveOwners) > 1
    /\ userRole' = [userRole EXCEPT ![u] = "editor"]
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, pendingInvite,
                   familyRevoked, currentGen, validTokens, usedTokens>>

RefreshRotate(g) ==
    /\ initialized
    /\ ~familyRevoked
    /\ g \in validTokens
    /\ currentGen < MaxGen
    /\ currentGen' = currentGen + 1
    /\ validTokens' = (validTokens \ {g}) \cup {currentGen + 1}
    /\ usedTokens' = usedTokens \cup {g}
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, userRole,
                   pendingInvite, familyRevoked>>

\* Presenting any already-rotated refresh token immediately revokes the entire session family.
RefreshReplay(g) ==
    /\ initialized
    /\ g \in usedTokens
    /\ familyRevoked' = TRUE
    /\ validTokens' = {}
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, userRole,
                   pendingInvite, currentGen, usedTokens>>

LogoutFamily ==
    /\ initialized
    /\ ~familyRevoked
    /\ familyRevoked' = TRUE
    /\ validTokens' = {}
    /\ UNCHANGED <<initialized, setupTokenConfigured, userStatus, userRole,
                   pendingInvite, currentGen, usedTokens>>

Next ==
    \/ \E u \in Users :
        \/ SetupOwner(u)
        \/ \E r \in {"owner", "editor"} : CreateInvite(u, r)
        \/ RevokeInvite(u)
        \/ AcceptInvite(u)
        \/ OIDCAutoProvision(u)
        \/ DisableUser(u)
        \/ EnableUser(u)
        \/ PromoteToOwner(u)
        \/ DemoteOwner(u)
    \/ \E g \in 1..MaxGen :
        \/ RefreshRotate(g)
        \/ RefreshReplay(g)
    \/ LogoutFamily

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

NoUsersBeforeInit ==
    ~initialized => (Cardinality(ActiveUsers) = 0 /\ Cardinality(PendingInvites) = 0)

CannotBootstrapWithoutSetupToken ==
    (~setupTokenConfigured) => ~initialized

AtLeastOneActiveOwner ==
    initialized => Cardinality(ActiveOwners) >= 1

SeatCapNeverExceeded ==
    Cardinality(ActiveUsers) <= MaxUsers

SeatReservationNeverExceeded ==
    Cardinality(ActiveUsers) + Cardinality(PendingInvites) <= MaxUsers

ActiveUserHasNoPendingInvite ==
    \A u \in Users : ~(userStatus[u] = "active" /\ pendingInvite[u])

RevokedFamilyHasNoValidTokens ==
    familyRevoked => (validTokens = {})

UsedAndValidTokensDisjoint ==
    (validTokens \cap usedTokens) = {}
=============================================================================
