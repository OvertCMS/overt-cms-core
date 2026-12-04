package domain

import "fmt"

// CanTransitionEntryStatus reports whether transitioning an entry from status `from`
// to status `to` is permitted by the canonical 5-state entry lifecycle machine.
//
// Canonical transition table:
//   - draft     -> draft | scheduled | published | archived | trashed
//   - scheduled -> scheduled | published | draft | trashed
//   - published -> published | draft | archived | trashed
//   - archived  -> draft | trashed
//   - trashed   -> draft
//
// Note: Permanent purge (`trashed -> purged`) is handled separately by CanPurgeEntryStatus,
// and action-specific guards additionally forbid no-op self-transitions on takedown/trash
// actions (UnpublishEntry on draft, ArchiveEntry on archived, TrashEntry on trashed) and
// require RestoreEntry for archived/trashed -> draft.
func CanTransitionEntryStatus(from, to string) bool {
	if !IsValidEntryStatus(from) || !IsValidEntryStatus(to) {
		return false
	}
	switch from {
	case EntryStatusDraft:
		return to == EntryStatusDraft ||
			to == EntryStatusScheduled ||
			to == EntryStatusPublished ||
			to == EntryStatusArchived ||
			to == EntryStatusTrashed
	case EntryStatusScheduled:
		return to == EntryStatusScheduled ||
			to == EntryStatusPublished ||
			to == EntryStatusDraft ||
			to == EntryStatusTrashed
	case EntryStatusPublished:
		return to == EntryStatusPublished ||
			to == EntryStatusDraft ||
			to == EntryStatusArchived ||
			to == EntryStatusTrashed
	case EntryStatusArchived:
		return to == EntryStatusDraft || to == EntryStatusTrashed
	case EntryStatusTrashed:
		return to == EntryStatusDraft
	default:
		return false
	}
}

// CanEditEntryStatus reports whether draft edits or version restores are allowed in status.
func CanEditEntryStatus(status string) bool {
	return status == EntryStatusDraft || status == EntryStatusScheduled || status == EntryStatusPublished
}

// CanPublishFromStatus reports whether PublishEntry is allowed from status.
func CanPublishFromStatus(status string) bool {
	return status == EntryStatusDraft || status == EntryStatusScheduled || status == EntryStatusPublished
}

// CanScheduleFromStatus reports whether ScheduleEntry is allowed from status.
func CanScheduleFromStatus(status string) bool {
	return status == EntryStatusDraft || status == EntryStatusScheduled
}

// CanUnpublishFromStatus reports whether UnpublishEntry is allowed from status.
// Only published (takedown to draft) and scheduled (cancel schedule to draft) may unpublish.
func CanUnpublishFromStatus(status string) bool {
	return status == EntryStatusPublished || status == EntryStatusScheduled
}

// CanArchiveFromStatus reports whether ArchiveEntry is allowed from status.
func CanArchiveFromStatus(status string) bool {
	return status == EntryStatusDraft || status == EntryStatusPublished
}

// CanTrashFromStatus reports whether TrashEntry is allowed from status.
func CanTrashFromStatus(status string) bool {
	return status == EntryStatusDraft || status == EntryStatusScheduled || status == EntryStatusPublished || status == EntryStatusArchived
}

// CanRestoreFromStatus reports whether RestoreEntry is allowed from status.
func CanRestoreFromStatus(status string) bool {
	return status == EntryStatusArchived || status == EntryStatusTrashed
}

// CanPurgeFromStatus reports whether permanent hard-delete (PurgeEntry) is allowed from status.
func CanPurgeFromStatus(status string) bool {
	return status == EntryStatusTrashed
}

// EntryEditableStatuses returns the canonical list of statuses that permit editing/version restore.
func EntryEditableStatuses() []string {
	return []string{EntryStatusDraft, EntryStatusScheduled, EntryStatusPublished}
}

// EntryPublishableStatuses returns the canonical list of statuses that permit PublishEntry.
func EntryPublishableStatuses() []string {
	return []string{EntryStatusDraft, EntryStatusScheduled, EntryStatusPublished}
}

// EntrySchedulableStatuses returns the canonical list of statuses that permit ScheduleEntry.
func EntrySchedulableStatuses() []string {
	return []string{EntryStatusDraft, EntryStatusScheduled}
}

// EntryUnpublishableStatuses returns the canonical list of statuses that permit UnpublishEntry.
func EntryUnpublishableStatuses() []string {
	return []string{EntryStatusPublished, EntryStatusScheduled}
}

// EntryArchivableStatuses returns the canonical list of statuses that permit ArchiveEntry.
func EntryArchivableStatuses() []string {
	return []string{EntryStatusDraft, EntryStatusPublished}
}

// EntryTrashableStatuses returns the canonical list of statuses that permit TrashEntry.
func EntryTrashableStatuses() []string {
	return []string{EntryStatusDraft, EntryStatusScheduled, EntryStatusPublished, EntryStatusArchived}
}

// EntryRestorableStatuses returns the canonical list of statuses that permit RestoreEntry.
func EntryRestorableStatuses() []string {
	return []string{EntryStatusArchived, EntryStatusTrashed}
}

// ValidateEntryStateInvariants checks that all lifecycle timestamp and snapshot fields on e
// satisfy the strict invariants for e.Status.
func ValidateEntryStateInvariants(e *Entry) error {
	if e == nil {
		return fmt.Errorf("entry is nil")
	}
	if !IsValidEntryStatus(e.Status) {
		return fmt.Errorf("invalid entry status %q", e.Status)
	}
	switch e.Status {
	case EntryStatusDraft:
		if e.ScheduledAt != nil {
			return fmt.Errorf("draft entry must not have scheduledAt")
		}
		if e.TrashedAt != nil {
			return fmt.Errorf("draft entry must not have trashedAt")
		}
		if e.UnpublishAt != nil {
			return fmt.Errorf("draft entry must not have unpublishAt")
		}
		if e.PublishedData != nil {
			return fmt.Errorf("draft entry must not have publishedData")
		}
	case EntryStatusScheduled:
		if e.ScheduledAt == nil || e.ScheduledAt.IsZero() {
			return fmt.Errorf("scheduled entry must have scheduledAt")
		}
		if e.TrashedAt != nil {
			return fmt.Errorf("scheduled entry must not have trashedAt")
		}
		if e.PublishedData != nil {
			return fmt.Errorf("scheduled entry must not have publishedData")
		}
		if e.UnpublishAt != nil && !e.UnpublishAt.After(*e.ScheduledAt) {
			return fmt.Errorf("scheduled entry unpublishAt must be strictly after scheduledAt")
		}
	case EntryStatusPublished:
		if e.PublishedData == nil {
			return fmt.Errorf("published entry must have publishedData")
		}
		if e.PublishedAt == nil || e.PublishedAt.IsZero() {
			return fmt.Errorf("published entry must have publishedAt")
		}
		if e.ScheduledAt != nil {
			return fmt.Errorf("published entry must not have scheduledAt")
		}
		if e.TrashedAt != nil {
			return fmt.Errorf("published entry must not have trashedAt")
		}
	case EntryStatusArchived:
		if e.ScheduledAt != nil {
			return fmt.Errorf("archived entry must not have scheduledAt")
		}
		if e.TrashedAt != nil {
			return fmt.Errorf("archived entry must not have trashedAt")
		}
		if e.UnpublishAt != nil {
			return fmt.Errorf("archived entry must not have unpublishAt")
		}
		if e.PublishedData != nil {
			return fmt.Errorf("archived entry must not have publishedData")
		}
	case EntryStatusTrashed:
		if e.TrashedAt == nil || e.TrashedAt.IsZero() {
			return fmt.Errorf("trashed entry must have trashedAt")
		}
		if e.ScheduledAt != nil {
			return fmt.Errorf("trashed entry must not have scheduledAt")
		}
		if e.UnpublishAt != nil {
			return fmt.Errorf("trashed entry must not have unpublishAt")
		}
		if e.PublishedData != nil {
			return fmt.Errorf("trashed entry must not have publishedData")
		}
	}
	return nil
}
