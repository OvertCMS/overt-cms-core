package collab

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/cache"
)

const (
	// DefaultTicketTTL is the validity window for single-use collaboration WebSocket tickets.
	DefaultTicketTTL = 60 * time.Second
	// TicketPrefix identifies single-use collaboration tickets.
	TicketPrefix = "ctk_"

	maxStoredTickets           = 16384
	ticketSweepInterval        = 10 * time.Second
	ticketStoreKeyPrefix       = "collab:ticket:"
	ticketRevokeUserKeyPrefix  = "collab:revoke:user:"
	ticketRevokeSessKeyPrefix  = "collab:revoke:session:"
	defaultTicketRevocationTTL = 5 * time.Minute
)

var (
	// ErrTicketInvalid indicates a missing, malformed, expired, revoked, or already-consumed ticket.
	ErrTicketInvalid = errors.New("collab: invalid, expired, or already used ticket")
	// ErrTicketScopeMismatch indicates a valid ticket bound to a different site or entry (ticket is burned).
	ErrTicketScopeMismatch = errors.New("collab: ticket is not valid for this site or entry")
)

type ticketState uint8

const (
	ticketIssued ticketState = iota
	ticketConsumed
	ticketRevoked
	ticketExpired
)

// Ticket represents a minted or consumed single-use collaboration WebSocket credential.
type Ticket struct {
	Token     string
	SiteID    string
	EntryID   string
	Identity  PeerIdentity
	CanEdit   bool
	ExpiresAt time.Time
}

type storedTicket struct {
	state     ticketState
	siteID    string
	entryID   string
	identity  PeerIdentity
	canEdit   bool
	expiresAt time.Time
}

type serializedTicket struct {
	SiteID    string       `json:"siteId"`
	EntryID   string       `json:"entryId"`
	Identity  PeerIdentity `json:"identity"`
	CanEdit   bool         `json:"canEdit"`
	IssuedAt  time.Time    `json:"issuedAt"`
	ExpiresAt time.Time    `json:"expiresAt"`
}

// TicketStore mints, revokes, and atomically consumes short-lived single-use collaboration tickets.
// When constructed with a non-nil cache.EphemeralStore (e.g., Redis), ticket state and revocations
// are shared across all replicas with atomic single-use GetDel consumption.
// Explicit in-memory ticket lifecycle under mu: Issued -> Consumed | Revoked | Expired.
type TicketStore struct {
	mu          sync.Mutex
	tickets     map[[32]byte]storedTicket
	peakTickets int
	lastSweep   time.Time
	nowFn       func() time.Time
	store       cache.EphemeralStore
	maxTTL      time.Duration
}

// NewTicketStore creates a TicketStore using the system UTC clock.
func NewTicketStore() *TicketStore {
	return NewTicketStoreWithClock(nil)
}

// NewTicketStoreWithClock creates a TicketStore with an optional custom clock function.
func NewTicketStoreWithClock(nowFn func() time.Time) *TicketStore {
	return NewTicketStoreWithStore(nil, nowFn)
}

// NewTicketStoreWithStore creates a TicketStore backed by an optional distributed
// cache.EphemeralStore and an optional custom clock function. When store is nil,
// it uses bounded in-memory storage identically to NewTicketStoreWithClock.
func NewTicketStoreWithStore(store cache.EphemeralStore, nowFn func() time.Time) *TicketStore {
	return &TicketStore{
		tickets: make(map[[32]byte]storedTicket),
		nowFn:   nowFn,
		store:   store,
		maxTTL:  DefaultTicketTTL,
	}
}

func (s *TicketStore) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func ticketStoreKey(hash [32]byte) string {
	return ticketStoreKeyPrefix + hex.EncodeToString(hash[:])
}

func (s *TicketStore) revocationTTL() time.Duration {
	s.mu.Lock()
	ttl := s.maxTTL
	s.mu.Unlock()
	if ttl < defaultTicketRevocationTTL {
		ttl = defaultTicketRevocationTTL
	}
	return ttl
}

func (s *TicketStore) isRevokedInStore(ctx context.Context, rec serializedTicket) bool {
	if rec.Identity.SessionID != "" {
		_, ok, err := s.store.Get(ctx, ticketRevokeSessKeyPrefix+rec.Identity.SessionID)
		if err != nil || ok {
			return true
		}
	}
	if rec.Identity.UserID != "" {
		raw, ok, err := s.store.Get(ctx, ticketRevokeUserKeyPrefix+rec.Identity.UserID)
		if err != nil {
			return true
		}
		if ok {
			revokedAtNano, parseErr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
			if parseErr != nil {
				return true
			}
			if !rec.IssuedAt.After(time.Unix(0, revokedAtNano).UTC()) {
				return true
			}
		}
	}
	return false
}

// Mint issues a cryptographically random 32-byte single-use ticket bound to (siteID, entryID, identity).
func (s *TicketStore) Mint(siteID, entryID string, identity PeerIdentity, ttl time.Duration) (Ticket, error) {
	return s.MintContext(context.Background(), siteID, entryID, identity, ttl)
}

// MintContext issues a cryptographically random 32-byte single-use ticket bound to (siteID, entryID, identity),
// propagating ctx to any distributed backing store.
func (s *TicketStore) MintContext(ctx context.Context, siteID, entryID string, identity PeerIdentity, ttl time.Duration) (Ticket, error) {
	if ttl <= 0 {
		ttl = DefaultTicketTTL
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Ticket{}, err
	}
	token := TicketPrefix + base64.RawURLEncoding.EncodeToString(raw)
	key := sha256.Sum256([]byte(token))

	now := s.now()
	expiresAt := now.Add(ttl)

	if s.store != nil {
		payload, err := json.Marshal(serializedTicket{
			SiteID:    siteID,
			EntryID:   entryID,
			Identity:  identity,
			CanEdit:   identity.CanEdit,
			IssuedAt:  now,
			ExpiresAt: expiresAt,
		})
		if err != nil {
			return Ticket{}, err
		}
		s.mu.Lock()
		if ttl > s.maxTTL {
			s.maxTTL = ttl
		}
		s.mu.Unlock()

		if err := s.store.Set(ctx, ticketStoreKey(key), payload, ttl); err != nil {
			return Ticket{}, err
		}
		return Ticket{
			Token:     token,
			SiteID:    siteID,
			EntryID:   entryID,
			Identity:  identity,
			CanEdit:   identity.CanEdit,
			ExpiresAt: expiresAt,
		}, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.tickets) >= maxStoredTickets || s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= ticketSweepInterval {
		s.sweepExpiredLocked(now)
	}
	if len(s.tickets) >= maxStoredTickets {
		s.evictEarliestLocked()
	}

	s.tickets[key] = storedTicket{
		state:     ticketIssued,
		siteID:    siteID,
		entryID:   entryID,
		identity:  identity,
		canEdit:   identity.CanEdit,
		expiresAt: expiresAt,
	}
	if len(s.tickets) > s.peakTickets {
		s.peakTickets = len(s.tickets)
	}

	return Ticket{
		Token:     token,
		SiteID:    siteID,
		EntryID:   entryID,
		Identity:  identity,
		CanEdit:   identity.CanEdit,
		ExpiresAt: expiresAt,
	}, nil
}

// PeekValid verifies that a ticket exists in the Issued state and has not expired without consuming it.
// Used before entry lookup so invalid/reused tickets return 401 without revealing entry existence.
func (s *TicketStore) PeekValid(token string) error {
	return s.PeekValidContext(context.Background(), token)
}

// PeekValidContext verifies that a ticket exists in the Issued state and has not expired without consuming it,
// propagating ctx to any distributed backing store.
func (s *TicketStore) PeekValidContext(ctx context.Context, token string) error {
	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, TicketPrefix) || len(trimmed) <= len(TicketPrefix) {
		return ErrTicketInvalid
	}
	key := sha256.Sum256([]byte(trimmed))
	now := s.now()

	if s.store != nil {
		raw, ok, err := s.store.Get(ctx, ticketStoreKey(key))
		if err != nil || !ok {
			return ErrTicketInvalid
		}
		var rec serializedTicket
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ErrTicketInvalid
		}
		if !rec.ExpiresAt.After(now) {
			return ErrTicketInvalid
		}
		if s.isRevokedInStore(ctx, rec) {
			return ErrTicketInvalid
		}
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tickets[key]
	if !ok || rec.state != ticketIssued {
		return ErrTicketInvalid
	}
	if !rec.expiresAt.After(now) {
		rec.state = ticketExpired
		delete(s.tickets, key)
		return ErrTicketInvalid
	}
	return nil
}

// Consume atomically validates and burns a single-use ticket for (expectedSiteID, expectedEntryID).
// Any consumption attempt against an unexpired ticket — including a scope mismatch — atomically
// transitions the ticket to Consumed and burns it to prevent repeated target-existence probing.
func (s *TicketStore) Consume(token, expectedSiteID, expectedEntryID string) (Ticket, error) {
	return s.ConsumeContext(context.Background(), token, expectedSiteID, expectedEntryID)
}

// ConsumeContext atomically validates and burns a single-use ticket for (expectedSiteID, expectedEntryID),
// propagating ctx to any distributed backing store.
func (s *TicketStore) ConsumeContext(ctx context.Context, token, expectedSiteID, expectedEntryID string) (Ticket, error) {
	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, TicketPrefix) || len(trimmed) <= len(TicketPrefix) {
		return Ticket{}, ErrTicketInvalid
	}
	key := sha256.Sum256([]byte(trimmed))
	now := s.now()

	if s.store != nil {
		raw, ok, err := s.store.GetDel(ctx, ticketStoreKey(key))
		if err != nil || !ok {
			return Ticket{}, ErrTicketInvalid
		}
		var rec serializedTicket
		if err := json.Unmarshal(raw, &rec); err != nil {
			return Ticket{}, ErrTicketInvalid
		}
		if !rec.ExpiresAt.After(now) {
			return Ticket{}, ErrTicketInvalid
		}
		if s.isRevokedInStore(ctx, rec) {
			return Ticket{}, ErrTicketInvalid
		}
		if rec.SiteID != expectedSiteID || rec.EntryID != expectedEntryID {
			return Ticket{}, ErrTicketScopeMismatch
		}
		return Ticket{
			SiteID:    rec.SiteID,
			EntryID:   rec.EntryID,
			Identity:  rec.Identity,
			CanEdit:   rec.CanEdit,
			ExpiresAt: rec.ExpiresAt,
		}, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= ticketSweepInterval {
		s.sweepExpiredLocked(now)
	}

	rec, ok := s.tickets[key]
	if !ok || rec.state != ticketIssued {
		return Ticket{}, ErrTicketInvalid
	}
	if !rec.expiresAt.After(now) {
		rec.state = ticketExpired
		delete(s.tickets, key)
		return Ticket{}, ErrTicketInvalid
	}
	// Transition Issued -> Consumed unconditionally on any redemption attempt.
	rec.state = ticketConsumed
	delete(s.tickets, key)

	if rec.siteID != expectedSiteID || rec.entryID != expectedEntryID {
		return Ticket{}, ErrTicketScopeMismatch
	}

	return Ticket{
		SiteID:    rec.siteID,
		EntryID:   rec.entryID,
		Identity:  rec.identity,
		CanEdit:   rec.canEdit,
		ExpiresAt: rec.expiresAt,
	}, nil
}

// RevokeByUser transitions all issued tickets belonging to userID to Revoked and deletes them.
// When backed by a distributed EphemeralStore, writes a short-TTL revocation marker so all
// replicas reject tickets issued for userID at or before the current timestamp.
func (s *TicketStore) RevokeByUser(userID string) int {
	return s.RevokeByUserContext(context.Background(), userID)
}

// RevokeByUserContext transitions all issued tickets belonging to userID to Revoked and deletes them,
// propagating ctx to any distributed backing store.
func (s *TicketStore) RevokeByUserContext(ctx context.Context, userID string) int {
	if s == nil || userID == "" {
		return 0
	}
	if s.store != nil {
		marker := []byte(strconv.FormatInt(s.now().UnixNano(), 10))
		if err := s.store.Set(ctx, ticketRevokeUserKeyPrefix+userID, marker, s.revocationTTL()); err != nil {
			return 0
		}
		return 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	revoked := 0
	for k, rec := range s.tickets {
		if rec.identity.UserID == userID {
			delete(s.tickets, k)
			revoked++
		}
	}
	return revoked
}

// RevokeBySession transitions all issued tickets bound to sessionID to Revoked and deletes them.
// When backed by a distributed EphemeralStore, writes a short-TTL revocation marker so all
// replicas reject tickets bound to sessionID.
func (s *TicketStore) RevokeBySession(sessionID string) int {
	return s.RevokeBySessionContext(context.Background(), sessionID)
}

// RevokeBySessionContext transitions all issued tickets bound to sessionID to Revoked and deletes them,
// propagating ctx to any distributed backing store.
func (s *TicketStore) RevokeBySessionContext(ctx context.Context, sessionID string) int {
	if s == nil || sessionID == "" {
		return 0
	}
	if s.store != nil {
		marker := []byte(strconv.FormatInt(s.now().UnixNano(), 10))
		if err := s.store.Set(ctx, ticketRevokeSessKeyPrefix+sessionID, marker, s.revocationTTL()); err != nil {
			return 0
		}
		return 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	revoked := 0
	for k, rec := range s.tickets {
		if rec.identity.SessionID == sessionID {
			delete(s.tickets, k)
			revoked++
		}
	}
	return revoked
}

// Count returns the number of currently stored (unexpired, issued) in-memory tickets.
func (s *TicketStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepExpiredLocked(s.now())
	return len(s.tickets)
}

func (s *TicketStore) sweepExpiredLocked(now time.Time) {
	for k, rec := range s.tickets {
		if rec.state != ticketIssued || !rec.expiresAt.After(now) {
			rec.state = ticketExpired
			delete(s.tickets, k)
		}
	}
	if (s.peakTickets >= 256 && len(s.tickets) == 0) || (s.peakTickets >= 1024 && len(s.tickets) <= s.peakTickets/4) {
		rebuilt := make(map[[32]byte]storedTicket, len(s.tickets))
		for k, rec := range s.tickets {
			rebuilt[k] = rec
		}
		s.tickets = rebuilt
		s.peakTickets = len(s.tickets)
	}
	s.lastSweep = now
}

func (s *TicketStore) evictEarliestLocked() {
	var (
		oldestKey [32]byte
		oldestExp time.Time
		found     bool
	)
	for k, rec := range s.tickets {
		if !found || rec.expiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = rec.expiresAt
			found = true
		}
	}
	if found {
		delete(s.tickets, oldestKey)
	}
}
