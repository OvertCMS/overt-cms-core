package httpx

import (
	"context"
	"net/http"
	"time"
)

const (
	// DefaultDeliveryTimeout bounds read-only Delivery Plane HTTP requests and writes.
	DefaultDeliveryTimeout = 15 * time.Second
	// DefaultAPITimeout bounds standard Agent and Admin Plane API requests and writes.
	DefaultAPITimeout = 30 * time.Second
	// DefaultLongRunningTimeout bounds media upload/sideload and portable export/import routes.
	DefaultLongRunningTimeout = 5 * time.Minute
)

// RequestTimeout returns middleware that sets a request context timeout and applies
// corresponding per-request read and write deadlines via http.ResponseController.
// Underlying ResponseWriters that do not support deadlines (e.g., httptest.ResponseRecorder)
// return http.ErrNotSupported, which is ignored.
func RequestTimeout(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if d <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), d)
			defer cancel()

			deadline, ok := ctx.Deadline()
			if !ok {
				deadline = time.Now().Add(d)
			}
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(deadline)
			_ = rc.SetWriteDeadline(deadline)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClearDeadlines clears any active HTTP read and write deadlines on w via
// http.ResponseController. Call immediately before WebSocket upgrades so
// long-lived hijacked connections are never severed by HTTP deadlines.
func ClearDeadlines(w http.ResponseWriter) {
	if w == nil {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
}

// ClearWriteDeadline clears any active HTTP write deadline on w while preserving
// the server's ReadTimeout on the request body side. Use for long-lived GET/HEAD
// response streams (such as media downloads) so an unread slow request body can
// never pin the connection after the response finishes.
func ClearWriteDeadline(w http.ResponseWriter) {
	if w == nil {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
}
