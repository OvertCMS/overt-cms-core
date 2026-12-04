package domain_test

import (
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

func TestErrorConstructorsAndEnvelopeSerialization(t *testing.T) {
	cause := errors.New("db password leaked")
	cases := []struct {
		name      string
		err       *domain.APIError
		status    int
		code      string
		retryable bool
	}{
		{"bad_request", domain.ErrBadRequest("", "bad"), domain.StatusBadRequest, "bad_request", false},
		{"unauthorized", domain.ErrUnauthorized("unauth"), domain.StatusUnauthorized, "unauthorized", false},
		{"forbidden", domain.ErrForbidden("", "nope"), domain.StatusForbidden, "forbidden", false},
		{"not_found", domain.ErrNotFound("", "missing"), domain.StatusNotFound, "not_found", false},
		{"method_not_allowed", domain.ErrMethodNotAllowed("nope"), domain.StatusMethodNotAllowed, "method_not_allowed", false},
		{"conflict", domain.ErrConflict("", "dup"), domain.StatusConflict, "conflict", false},
		{"validation", domain.ErrValidation("invalid", domain.ValidationIssue{
			Field:          "timezone",
			Label:          "Timezone",
			Code:           "invalid_timezone",
			Message:        "bad timezone",
			Constraint:     map[string]any{"format": "IANA"},
			Instruction:    "Use an IANA timezone like UTC",
			SearchEndpoint: "/admin-api/v1/timezones",
		}), domain.StatusUnprocessableEntity, "validation_error", false},
		{"rate_limited", domain.ErrRateLimited("slow down"), domain.StatusTooManyRequests, "rate_limited", true},
		{"internal", domain.ErrInternal("boom", cause), domain.StatusInternalServerError, "internal_error", true},
		{"unavailable", domain.ErrServiceUnavailable("down"), domain.StatusServiceUnavailable, "service_unavailable", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Status != tc.status {
				t.Fatalf("expected status %d, got %d", tc.status, tc.err.Status)
			}
			if tc.err.Code != tc.code {
				t.Fatalf("expected code %q, got %q", tc.code, tc.err.Code)
			}
			if tc.err.Retryable != tc.retryable {
				t.Fatalf("expected retryable=%v, got %v", tc.retryable, tc.err.Retryable)
			}
			if tc.err.Applied {
				t.Fatal("expected applied=false")
			}

			body, err := json.Marshal(domain.ErrorEnvelope{Error: tc.err})
			if err != nil {
				t.Fatalf("marshal envelope: %v", err)
			}
			var raw map[string]map[string]any
			if err := json.Unmarshal(body, &raw); err != nil {
				t.Fatalf("unmarshal envelope: %v", err)
			}
			errObj, ok := raw["error"]
			if !ok {
				t.Fatalf("expected top-level error key, got %v", raw)
			}
			if _, leaked := errObj["Cause"]; leaked {
				t.Fatal("Cause must not be serialized in JSON")
			}
			if _, leaked := errObj["Status"]; leaked {
				t.Fatal("Status must not be serialized in JSON")
			}
			if strings.Contains(string(body), "db password leaked") {
				t.Fatal("internal cause leaked into serialized envelope")
			}
			if applied, ok := errObj["applied"]; !ok || applied != false {
				t.Fatalf("expected applied:false, got %v (present=%v)", applied, ok)
			}
			if retryable, ok := errObj["retryable"]; !ok || retryable != tc.retryable {
				t.Fatalf("expected retryable:%v, got %v", tc.retryable, retryable)
			}
		})
	}

	internal := domain.ErrInternal("boom", cause)
	if !errors.Is(internal, cause) {
		t.Fatal("expected APIError.Unwrap to expose Cause")
	}
	if got := internal.Error(); got != "internal_error: boom" {
		t.Fatalf("unexpected Error() string %q", got)
	}
}

func TestDomainHasNoNetHTTPDependency(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read domain dir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" {
			continue
		}
		f, err := parser.ParseFile(fset, entry.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		checked++
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if path == "net/http" || strings.HasPrefix(path, "net/http/") {
				t.Fatalf("internal/domain file %s must not import %q", entry.Name(), path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected to inspect at least one Go file in internal/domain")
	}
}
