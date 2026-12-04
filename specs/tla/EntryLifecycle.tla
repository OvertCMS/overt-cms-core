--------------------------- MODULE EntryLifecycle ---------------------------
(*
 * Formal specification of OvertCMS Core entry lifecycle state machine,
 * snapshot/timestamp invariants, active slug uniqueness, and atomic
 * multi-entry import swaps (ImportEntriesAtomic).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Entries,       \* e.g. {"e1", "e2"}
    Slugs,         \* e.g. {"s1", "s2"}
    MaxVersion     \* bound state space for exhaustive TLC checking

VARIABLES
    exists,           \* [Entries -> BOOLEAN]
    status,           \* [Entries -> {"draft", "scheduled", "published", "archived", "trashed"}]
    slug,             \* [Entries -> Slugs]
    version,          \* [Entries -> 0..MaxVersion]
    hasPublishedData, \* [Entries -> BOOLEAN]
    hasPublishedRefs, \* [Entries -> BOOLEAN]
    hasScheduledAt,   \* [Entries -> BOOLEAN]
    hasUnpublishAt,   \* [Entries -> BOOLEAN]
    hasTrashedAt      \* [Entries -> BOOLEAN]

vars == <<exists, status, slug, version, hasPublishedData, hasPublishedRefs,
          hasScheduledAt, hasUnpublishAt, hasTrashedAt>>

Statuses == {"draft", "scheduled", "published", "archived", "trashed"}

TypeOK ==
    /\ exists \in [Entries -> BOOLEAN]
    /\ status \in [Entries -> Statuses]
    /\ slug \in [Entries -> Slugs]
    /\ version \in [Entries -> 0..MaxVersion]
    /\ hasPublishedData \in [Entries -> BOOLEAN]
    /\ hasPublishedRefs \in [Entries -> BOOLEAN]
    /\ hasScheduledAt \in [Entries -> BOOLEAN]
    /\ hasUnpublishAt \in [Entries -> BOOLEAN]
    /\ hasTrashedAt \in [Entries -> BOOLEAN]

SlugFreeFor(e, s) ==
    \A other \in Entries :
        (other # e /\ exists[other] /\ status[other] # "trashed") => slug[other] # s

Init ==
    /\ exists = [e \in Entries |-> FALSE]
    /\ status = [e \in Entries |-> "draft"]
    /\ slug = [e \in Entries |-> CHOOSE s \in Slugs : TRUE]
    /\ version = [e \in Entries |-> 0]
    /\ hasPublishedData = [e \in Entries |-> FALSE]
    /\ hasPublishedRefs = [e \in Entries |-> FALSE]
    /\ hasScheduledAt = [e \in Entries |-> FALSE]
    /\ hasUnpublishAt = [e \in Entries |-> FALSE]
    /\ hasTrashedAt = [e \in Entries |-> FALSE]

CreateDraft(e, s) ==
    /\ ~exists[e]
    /\ SlugFreeFor(e, s)
    /\ exists' = [exists EXCEPT ![e] = TRUE]
    /\ status' = [status EXCEPT ![e] = "draft"]
    /\ slug' = [slug EXCEPT ![e] = s]
    /\ version' = [version EXCEPT ![e] = 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]

CreatePublished(e, s, withRefs, withUnpub) ==
    /\ ~exists[e]
    /\ SlugFreeFor(e, s)
    /\ exists' = [exists EXCEPT ![e] = TRUE]
    /\ status' = [status EXCEPT ![e] = "published"]
    /\ slug' = [slug EXCEPT ![e] = s]
    /\ version' = [version EXCEPT ![e] = 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = TRUE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = withRefs]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = withUnpub]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]

Publish(e, withRefs, withUnpub) ==
    /\ exists[e]
    /\ status[e] \in {"draft", "scheduled", "published", "archived"}
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "published"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = TRUE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = withRefs]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = withUnpub]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

Schedule(e, withUnpub) ==
    /\ exists[e]
    /\ status[e] \in {"draft", "scheduled"}
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "scheduled"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = TRUE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = withUnpub]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

AutoPublish(e, withRefs) ==
    /\ exists[e]
    /\ status[e] = "scheduled"
    /\ hasScheduledAt[e]
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "published"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = TRUE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = withRefs]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug, hasUnpublishAt, hasTrashedAt>>

AutoUnpublish(e) ==
    /\ exists[e]
    /\ status[e] = "published"
    /\ hasUnpublishAt[e]
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "draft"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

Unpublish(e) ==
    /\ exists[e]
    /\ status[e] \in {"published", "scheduled"}
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "draft"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

Archive(e) ==
    /\ exists[e]
    /\ status[e] \in {"draft", "scheduled", "published"}
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "archived"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

Trash(e) ==
    /\ exists[e]
    /\ status[e] # "trashed"
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "trashed"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = TRUE]
    /\ UNCHANGED <<exists, slug>>

Restore(e) ==
    /\ exists[e]
    /\ status[e] = "trashed"
    /\ SlugFreeFor(e, slug[e])
    /\ version[e] < MaxVersion
    /\ status' = [status EXCEPT ![e] = "draft"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

\* Atomic multi-entry slug swap matching ImportEntriesAtomic (two active entries trade slugs).
ImportSwapSlugsAtomic(e1, e2) ==
    /\ e1 # e2
    /\ exists[e1] /\ exists[e2]
    /\ status[e1] # "trashed" /\ status[e2] # "trashed"
    /\ slug[e1] # slug[e2]
    /\ version[e1] < MaxVersion /\ version[e2] < MaxVersion
    /\ slug' = [slug EXCEPT ![e1] = slug[e2], ![e2] = slug[e1]]
    /\ version' = [version EXCEPT ![e1] = @ + 1, ![e2] = @ + 1]
    /\ UNCHANGED <<exists, status, hasPublishedData, hasPublishedRefs,
                   hasScheduledAt, hasUnpublishAt, hasTrashedAt>>

\* Atomic import of an archived entry clears published snapshot & published refs.
ImportArchiveEntry(e) ==
    /\ exists[e]
    /\ version[e] < MaxVersion
    /\ SlugFreeFor(e, slug[e])
    /\ status' = [status EXCEPT ![e] = "archived"]
    /\ version' = [version EXCEPT ![e] = @ + 1]
    /\ hasPublishedData' = [hasPublishedData EXCEPT ![e] = FALSE]
    /\ hasPublishedRefs' = [hasPublishedRefs EXCEPT ![e] = FALSE]
    /\ hasScheduledAt' = [hasScheduledAt EXCEPT ![e] = FALSE]
    /\ hasUnpublishAt' = [hasUnpublishAt EXCEPT ![e] = FALSE]
    /\ hasTrashedAt' = [hasTrashedAt EXCEPT ![e] = FALSE]
    /\ UNCHANGED <<exists, slug>>

Next ==
    \/ \E e \in Entries, s \in Slugs :
        \/ CreateDraft(e, s)
        \/ \E r \in BOOLEAN, u \in BOOLEAN : CreatePublished(e, s, r, u)
    \/ \E e \in Entries :
        \/ \E r \in BOOLEAN, u \in BOOLEAN : Publish(e, r, u)
        \/ \E u \in BOOLEAN : Schedule(e, u)
        \/ \E r \in BOOLEAN : AutoPublish(e, r)
        \/ AutoUnpublish(e)
        \/ Unpublish(e)
        \/ Archive(e)
        \/ Trash(e)
        \/ Restore(e)
        \/ ImportArchiveEntry(e)
    \/ \E e1 \in Entries, e2 \in Entries : ImportSwapSlugsAtomic(e1, e2)

Spec == Init /\ [][Next]_vars

\* ======================= SAFETY INVARIANTS =======================

StateFieldInvariants ==
    \A e \in Entries : exists[e] =>
        /\ version[e] >= 1
        /\ (status[e] = "draft" =>
              ~hasPublishedData[e] /\ ~hasPublishedRefs[e] /\ ~hasScheduledAt[e]
              /\ ~hasUnpublishAt[e] /\ ~hasTrashedAt[e])
        /\ (status[e] = "scheduled" =>
              hasScheduledAt[e] /\ ~hasPublishedData[e] /\ ~hasPublishedRefs[e]
              /\ ~hasTrashedAt[e])
        /\ (status[e] = "published" =>
              hasPublishedData[e] /\ ~hasScheduledAt[e] /\ ~hasTrashedAt[e])
        /\ (status[e] = "archived" =>
              ~hasPublishedData[e] /\ ~hasPublishedRefs[e] /\ ~hasScheduledAt[e]
              /\ ~hasUnpublishAt[e] /\ ~hasTrashedAt[e])
        /\ (status[e] = "trashed" =>
              hasTrashedAt[e] /\ ~hasPublishedData[e] /\ ~hasPublishedRefs[e]
              /\ ~hasScheduledAt[e] /\ ~hasUnpublishAt[e])

PublishedRefsOnlyWhenPublished ==
    \A e \in Entries : hasPublishedRefs[e] => (exists[e] /\ status[e] = "published" /\ hasPublishedData[e])

ActiveSlugUniqueness ==
    \A e1 \in Entries, e2 \in Entries :
        (e1 # e2 /\ exists[e1] /\ exists[e2] /\ status[e1] # "trashed" /\ status[e2] # "trashed")
        => slug[e1] # slug[e2]
=============================================================================
