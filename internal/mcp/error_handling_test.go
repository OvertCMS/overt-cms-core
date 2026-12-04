package mcp

import (
	"net/http"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

func TestToolErrorEnvelopeWrappedSerializationFailureMapsTo503(t *testing.T) {
	wrapped := domain.ErrInternal("failed to write entry", store.ErrSerializationFailure)
	status, env := toolErrorEnvelope(wrapped)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("expected status 503 for wrapped ErrSerializationFailure, got %d (env=%+v)", status, env)
	}
	if env.Error == nil || env.Error.Code != "serialization_conflict" {
		t.Fatalf("expected code serialization_conflict, got %+v", env.Error)
	}
}
