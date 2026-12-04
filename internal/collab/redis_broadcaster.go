package collab

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	redisCollabChannelPrefix    = "overtcms:collab:"
	defaultBroadcastOpTimeout   = 3 * time.Second
	defaultPubSubHealthInterval = 15 * time.Second
	subReconnectBackoff         = 100 * time.Millisecond
	maxSubReconnectBackoff      = 5 * time.Second
)

var _ Broadcaster = (*RedisBroadcaster)(nil)

type subReadiness struct {
	once sync.Once
	done chan struct{}
	err  error
}

func (r *subReadiness) resolve(err error) {
	r.once.Do(func() {
		r.err = err
		close(r.done)
	})
}

// RedisBroadcaster implements Broadcaster backed by Redis Pub/Sub using a single
// shared multiplexed *redis.PubSub connection and a single reader goroutine across
// all active room channels ("overtcms:collab:<roomID>").
type RedisBroadcaster struct {
	client              redis.UniversalClient
	instanceID          string
	healthCheckInterval time.Duration

	opMu      sync.Mutex
	nextOpID  uint64
	opCancels map[uint64]context.CancelFunc
	opClosed  bool

	// subOpMu serializes wire-level PubSub Subscribe/Unsubscribe commands so
	// concurrent subscribe and last-unsubscribe calls for the same channel can
	// never reorder on the wire. Lock hierarchy: subOpMu -> mu.
	subOpMu sync.Mutex

	mu             sync.Mutex
	closed         bool
	pubsub         *redis.PubSub
	readDone       chan struct{}
	readCancel     context.CancelFunc
	nextSubID      uint64
	channelSubs    map[string]map[uint64]func(BroadcastMessage)
	channelReady   map[string]*subReadiness
	everSubscribed map[string]bool
	wg             sync.WaitGroup
}

// NewRedisBroadcaster creates a RedisBroadcaster with a randomly generated unique instance ID.
func NewRedisBroadcaster(client redis.UniversalClient) *RedisBroadcaster {
	return NewRedisBroadcasterWithID(client, "")
}

// NewRedisBroadcasterWithID creates a RedisBroadcaster with an explicit instance ID.
// If instanceID is empty, a UUID v4 is generated automatically.
func NewRedisBroadcasterWithID(client redis.UniversalClient, instanceID string) *RedisBroadcaster {
	if instanceID == "" {
		instanceID = uuid.NewString()
	}
	return &RedisBroadcaster{
		client:              client,
		instanceID:          instanceID,
		healthCheckInterval: defaultPubSubHealthInterval,
		opCancels:           make(map[uint64]context.CancelFunc),
		channelSubs:         make(map[string]map[uint64]func(BroadcastMessage)),
		channelReady:        make(map[string]*subReadiness),
		everSubscribed:      make(map[string]bool),
	}
}

// SetHealthCheckInterval configures the Pub/Sub idle PING health-check interval
// used to detect half-open TCP connections. Must be called before first Subscribe.
func (b *RedisBroadcaster) SetHealthCheckInterval(d time.Duration) {
	if b == nil || d <= 0 {
		return
	}
	b.mu.Lock()
	b.healthCheckInterval = d
	b.mu.Unlock()
}

// InstanceID returns the unique identifier for this broadcaster instance.
func (b *RedisBroadcaster) InstanceID() string {
	if b == nil {
		return ""
	}
	return b.instanceID
}

func (b *RedisBroadcaster) cancelAllOps() {
	b.opMu.Lock()
	b.opClosed = true
	cancels := b.opCancels
	b.opCancels = nil
	b.opMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (b *RedisBroadcaster) opCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		derived context.Context
		cancel  context.CancelFunc
	)
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		derived, cancel = context.WithCancel(ctx)
	} else {
		derived, cancel = context.WithTimeout(ctx, defaultBroadcastOpTimeout)
	}
	if b == nil {
		return derived, cancel
	}
	b.opMu.Lock()
	if b.opClosed {
		b.opMu.Unlock()
		cancel()
		return derived, cancel
	}
	if b.opCancels == nil {
		b.opCancels = make(map[uint64]context.CancelFunc)
	}
	b.nextOpID++
	id := b.nextOpID
	b.opCancels[id] = cancel
	b.opMu.Unlock()

	var cleanupOnce sync.Once
	return derived, func() {
		cleanupOnce.Do(func() {
			b.opMu.Lock()
			delete(b.opCancels, id)
			b.opMu.Unlock()
			cancel()
		})
	}
}

// Publish serializes msg as JSON and publishes it to the room's Redis Pub/Sub channel.
func (b *RedisBroadcaster) Publish(ctx context.Context, roomID string, msg BroadcastMessage) error {
	if b == nil || b.client == nil {
		return ErrBroadcasterClosed
	}
	if roomID == "" {
		return errors.New("collab: roomID must not be empty")
	}

	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return ErrBroadcasterClosed
	}

	if msg.OriginInstanceID == "" {
		msg.OriginInstanceID = b.instanceID
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	opCtx, cancel := b.opCtx(ctx)
	defer cancel()
	if err := b.client.Publish(opCtx, redisCollabChannelPrefix+roomID, raw).Err(); err != nil {
		if !errors.Is(err, context.Canceled) {
			slog.Warn("collab redis publish failed",
				"instance_id", b.instanceID,
				"room_id", roomID,
				"kind", msg.Kind,
				"error", err,
			)
		}
		return err
	}
	return nil
}

// Subscribe registers handler on the room's Redis Pub/Sub channel over the single shared
// multiplexed PubSub connection, lazily starting the shared reader goroutine on first use,
// and waits for Redis subscription confirmation before returning. Calling the returned
// unsubscribe function removes the handler and unsubscribes the channel when its last
// local subscriber leaves.
func (b *RedisBroadcaster) Subscribe(ctx context.Context, roomID string, handler func(BroadcastMessage)) (func(), error) {
	if b == nil || b.client == nil {
		return nil, ErrBroadcasterClosed
	}
	if roomID == "" {
		return nil, errors.New("collab: roomID must not be empty")
	}
	if handler == nil {
		return nil, errors.New("collab: broadcast handler must not be nil")
	}

	opCtx, opCancel := b.opCtx(ctx)
	defer opCancel()
	detachedCtx := context.WithoutCancel(ctx)

	channel := redisCollabChannelPrefix + roomID

	b.subOpMu.Lock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.subOpMu.Unlock()
		return nil, ErrBroadcasterClosed
	}
	if b.pubsub == nil {
		readCtx, readCancel := context.WithCancel(detachedCtx)
		readDone := make(chan struct{})
		b.readDone = readDone
		b.readCancel = readCancel
		b.pubsub = b.client.Subscribe(readCtx)
		b.wg.Add(1)
		go b.readLoop(readCtx, b.pubsub, readDone)
	}
	ps := b.pubsub
	readDone := b.readDone

	b.nextSubID++
	subID := b.nextSubID

	subs, exists := b.channelSubs[channel]
	var (
		ready       *subReadiness
		needWireSub bool
	)
	if !exists {
		subs = make(map[uint64]func(BroadcastMessage))
		b.channelSubs[channel] = subs
		ready = &subReadiness{done: make(chan struct{})}
		b.channelReady[channel] = ready
		needWireSub = true
	} else {
		ready = b.channelReady[channel]
	}
	subs[subID] = handler
	b.mu.Unlock()

	if needWireSub {
		if err := ps.Subscribe(opCtx, channel); err != nil {
			b.mu.Lock()
			if curSubs := b.channelSubs[channel]; curSubs != nil {
				delete(curSubs, subID)
				if len(curSubs) == 0 {
					delete(b.channelSubs, channel)
					delete(b.channelReady, channel)
					delete(b.everSubscribed, channel)
				}
			}
			b.mu.Unlock()
			ready.resolve(err)
			// Remove channel from go-redis's internal channel set without initiating a new dial.
			canceledCtx, cancelNow := context.WithCancel(detachedCtx)
			cancelNow()
			_ = ps.Unsubscribe(canceledCtx, channel)
			b.subOpMu.Unlock()

			if !errors.Is(err, redis.ErrClosed) && !errors.Is(err, context.Canceled) {
				slog.Warn("collab redis pubsub subscribe failed",
					"instance_id", b.instanceID,
					"channel", channel,
					"error", err,
				)
			}
			return nil, err
		}
	}
	b.subOpMu.Unlock()

	// Wait for Redis subscription readiness before returning so messages published
	// immediately after Subscribe are never dropped.
	select {
	case <-ready.done:
		if ready.err != nil {
			b.unsubscribeByID(detachedCtx, channel, subID)
			return nil, ready.err
		}
	case <-opCtx.Done():
		b.unsubscribeByID(detachedCtx, channel, subID)
		return nil, opCtx.Err()
	case <-readDone:
		b.unsubscribeByID(detachedCtx, channel, subID)
		return nil, ErrBroadcasterClosed
	}

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			b.unsubscribeByID(detachedCtx, channel, subID)
		})
	}
	return stop, nil
}

func (b *RedisBroadcaster) unsubscribeByID(parent context.Context, channel string, subID uint64) {
	b.subOpMu.Lock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.subOpMu.Unlock()
		return
	}
	subs := b.channelSubs[channel]
	delete(subs, subID)
	needWireUnsub := false
	if len(subs) == 0 {
		delete(b.channelSubs, channel)
		delete(b.channelReady, channel)
		delete(b.everSubscribed, channel)
		needWireUnsub = b.pubsub != nil
	}
	ps := b.pubsub
	b.mu.Unlock()

	if needWireUnsub {
		unsubCtx, cancel := b.opCtx(parent)
		if err := ps.Unsubscribe(unsubCtx, channel); err != nil && !errors.Is(err, redis.ErrClosed) && !errors.Is(err, context.Canceled) {
			slog.Warn("collab redis pubsub unsubscribe failed",
				"instance_id", b.instanceID,
				"channel", channel,
				"error", err,
			)
		}
		cancel()
	}
	b.subOpMu.Unlock()
}

func (b *RedisBroadcaster) markChannelReadyAndCheckResub(channel string) bool {
	b.mu.Lock()
	ready := b.channelReady[channel]
	wasSubscribed := b.everSubscribed[channel]
	if _, active := b.channelSubs[channel]; active {
		b.everSubscribed[channel] = true
	}
	b.mu.Unlock()
	if ready != nil {
		ready.resolve(nil)
	}
	return wasSubscribed
}

func (b *RedisBroadcaster) handlersForChannel(channel string) []func(BroadcastMessage) {
	b.mu.Lock()
	subs := b.channelSubs[channel]
	if len(subs) == 0 {
		b.mu.Unlock()
		return nil
	}
	out := make([]func(BroadcastMessage), 0, len(subs))
	for _, fn := range subs {
		out = append(out, fn)
	}
	b.mu.Unlock()
	return out
}

func (b *RedisBroadcaster) reconnectPubSub(readCtx context.Context, oldPS *redis.PubSub) (*redis.PubSub, bool) {
	// Close the dead/half-open PubSub first (outside subOpMu) so any Subscribe/Unsubscribe
	// stalled on the half-open socket unblocks immediately instead of waiting for opCtx deadline.
	if oldPS != nil {
		_ = oldPS.Close()
	}

	b.subOpMu.Lock()
	b.mu.Lock()
	if b.closed || readCtx.Err() != nil {
		b.mu.Unlock()
		b.subOpMu.Unlock()
		return nil, false
	}
	newPS := b.client.Subscribe(readCtx)
	b.pubsub = newPS
	channels := make([]string, 0, len(b.channelSubs))
	for ch := range b.channelSubs {
		channels = append(channels, ch)
	}
	b.mu.Unlock()

	var subErr error
	if len(channels) > 0 {
		resubCtx, cancel := b.opCtx(readCtx)
		subErr = newPS.Subscribe(resubCtx, channels...)
		cancel()
	} else {
		// Probe Redis liveness even when zero room channels are currently active so
		// reconnectPubSub never falsely reports success during a Redis outage (which
		// would reset backoff and cause a tight reconnect/log spin).
		pingCtx, cancel := b.opCtx(readCtx)
		subErr = newPS.Ping(pingCtx)
		cancel()
	}
	b.subOpMu.Unlock()

	if errors.Is(subErr, redis.ErrClosed) {
		_ = newPS.Close()
		return nil, false
	}
	if subErr != nil {
		if readCtx.Err() == nil {
			slog.Warn("collab redis pubsub resubscribe failed",
				"instance_id", b.instanceID,
				"channel_count", len(channels),
				"error", subErr,
			)
		}
		return newPS, false
	}

	// Active room handlers are notified with BroadcastKindResync as soon as Redis
	// confirms each re-subscription (*redis.Subscription{Kind: "subscribe"}) in readLoop,
	// avoiding duplicate resyncs and ensuring the subscription is live before resync starts.
	return newPS, true
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (b *RedisBroadcaster) readLoop(readCtx context.Context, ps *redis.PubSub, readDone chan struct{}) {
	defer close(readDone)
	defer b.wg.Done()
	defer func() {
		if ps != nil {
			_ = ps.Close()
		}
	}()

	b.mu.Lock()
	healthInterval := b.healthCheckInterval
	b.mu.Unlock()
	if healthInterval <= 0 {
		healthInterval = defaultPubSubHealthInterval
	}

	backoff := subReconnectBackoff
	awaitingPong := false
	reconnectedSinceLastMsg := false

	for {
		if readCtx.Err() != nil {
			return
		}
		msg, err := ps.ReceiveTimeout(readCtx, healthInterval)
		if err != nil {
			if readCtx.Err() != nil || errors.Is(err, redis.ErrClosed) {
				return
			}
			// Idle read timeout: probe connection liveness with PING; if a prior PING
			// went unanswered, treat the connection as half-open and force reconnect.
			if isTimeoutErr(err) {
				if !awaitingPong {
					pingTimeout := healthInterval
					if pingTimeout > defaultBroadcastOpTimeout {
						pingTimeout = defaultBroadcastOpTimeout
					}
					pingCtx, cancel := context.WithTimeout(readCtx, pingTimeout)
					pingErr := ps.Ping(pingCtx)
					cancel()
					if pingErr == nil {
						awaitingPong = true
						continue
					}
					err = pingErr
				} else {
					err = errors.New("collab redis pubsub health check pong timeout (half-open connection)")
				}
			}
			if readCtx.Err() != nil || errors.Is(err, redis.ErrClosed) {
				return
			}
			b.mu.Lock()
			closed := b.closed
			b.mu.Unlock()
			if closed {
				return
			}

			slog.Warn("collab redis pubsub receive failed; reconnecting",
				"instance_id", b.instanceID,
				"backoff", backoff,
				"error", err,
			)
			awaitingPong = false
			newPS, ok := b.reconnectPubSub(readCtx, ps)
			ps = newPS
			if ps == nil {
				return
			}
			// Never reset backoff until ReceiveTimeout actually succeeds on the new
			// Pub/Sub connection. Allow a single immediate retry on the first clean
			// reconnect; subsequent failures before a healthy frame always back off.
			if ok && !reconnectedSinceLastMsg {
				reconnectedSinceLastMsg = true
				continue
			}

			timer := time.NewTimer(backoff)
			select {
			case <-readCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > maxSubReconnectBackoff {
				backoff = maxSubReconnectBackoff
			}
			continue
		}

		backoff = subReconnectBackoff
		awaitingPong = false
		reconnectedSinceLastMsg = false

		switch m := msg.(type) {
		case *redis.Pong:
			// Connection confirmed alive.
		case *redis.Subscription:
			if m.Kind == "subscribe" {
				if b.markChannelReadyAndCheckResub(m.Channel) {
					// go-redis transparently re-subscribed after a real Redis restart
					// without surfacing an error from ReceiveTimeout: notify room
					// handlers so peers resync any missed updates.
					for _, handler := range b.handlersForChannel(m.Channel) {
						if readCtx.Err() != nil {
							return
						}
						handler(BroadcastMessage{Kind: BroadcastKindResync})
					}
				}
			}
		case *redis.Message:
			var bm BroadcastMessage
			if err := json.Unmarshal([]byte(m.Payload), &bm); err != nil {
				slog.Warn("collab redis pubsub invalid payload",
					"instance_id", b.instanceID,
					"channel", m.Channel,
					"error", err,
				)
				continue
			}
			for _, handler := range b.handlersForChannel(m.Channel) {
				if readCtx.Err() != nil {
					return
				}
				handler(bm)
			}
		}
	}
}

// Close stops the shared reader loop, closes the single multiplexed PubSub connection,
// and waits for the reader goroutine to exit cleanly. It is idempotent and does not
// close the underlying Redis client.
func (b *RedisBroadcaster) Close() error {
	if b == nil {
		return nil
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.wg.Wait()
		return nil
	}
	b.closed = true
	readCancel := b.readCancel
	ps := b.pubsub
	b.readDone = nil
	b.readCancel = nil
	b.pubsub = nil
	readyList := make([]*subReadiness, 0, len(b.channelReady))
	for _, r := range b.channelReady {
		readyList = append(readyList, r)
	}
	b.channelSubs = make(map[string]map[uint64]func(BroadcastMessage))
	b.channelReady = make(map[string]*subReadiness)
	b.everSubscribed = make(map[string]bool)
	b.mu.Unlock()

	for _, r := range readyList {
		r.resolve(ErrBroadcasterClosed)
	}
	b.cancelAllOps()
	if readCancel != nil {
		readCancel()
	}
	if ps != nil {
		_ = ps.Close()
	}
	b.wg.Wait()
	return nil
}
