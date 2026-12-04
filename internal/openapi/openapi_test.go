package openapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/openapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/admin"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

var planes = []string{openapi.Delivery, openapi.Agent, openapi.Admin}

var httpMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true, "trace": true,
}

func loadSpec(t *testing.T, plane string) map[string]any {
	t.Helper()
	raw, err := openapi.Spec(plane)
	if err != nil {
		t.Fatalf("Spec(%q): %v", plane, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s.json is not valid JSON: %v", plane, err)
	}
	return doc
}

// specOperations returns "METHOD /path" for every operation in doc.
func specOperations(doc map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	paths, _ := doc["paths"].(map[string]any)
	for path, item := range paths {
		ops, _ := item.(map[string]any)
		for method, op := range ops {
			if !httpMethods[method] {
				continue
			}
			opMap, _ := op.(map[string]any)
			out[strings.ToUpper(method)+" "+path] = opMap
		}
	}
	return out
}

// collectRefs gathers every "$ref" string in v.
func collectRefs(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "$ref" {
				if s, ok := child.(string); ok {
					*out = append(*out, s)
				}
				continue
			}
			collectRefs(child, out)
		}
	case []any:
		for _, child := range x {
			collectRefs(child, out)
		}
	}
}

func resolvePointer(doc map[string]any, ref string) bool {
	if !strings.HasPrefix(ref, "#/") {
		return false
	}
	var cur any = doc
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		if cur, ok = m[part]; !ok {
			return false
		}
	}
	return true
}

var pathParamRe = regexp.MustCompile(`\{(\w+)\}`)

func TestSpecsAreWellFormedOpenAPI31(t *testing.T) {
	for _, plane := range planes {
		t.Run(plane, func(t *testing.T) {
			doc := loadSpec(t, plane)
			if doc["openapi"] != "3.1.0" {
				t.Fatalf("openapi = %v, want 3.1.0", doc["openapi"])
			}
			info, _ := doc["info"].(map[string]any)
			if info == nil || info["title"] == "" || info["version"] == "" {
				t.Fatalf("info.title and info.version are required, got %v", info)
			}

			ops := specOperations(doc)
			if len(ops) == 0 {
				t.Fatal("spec has no operations")
			}
			seenIDs := map[string]string{}
			for key, op := range ops {
				id, _ := op["operationId"].(string)
				if id == "" {
					t.Errorf("%s: missing operationId", key)
				} else if prev, dup := seenIDs[id]; dup {
					t.Errorf("operationId %q used by both %s and %s", id, prev, key)
				} else {
					seenIDs[id] = key
				}
				if resp, _ := op["responses"].(map[string]any); len(resp) == 0 {
					t.Errorf("%s: no responses", key)
				}
				// Every {param} in the path template must be declared as a required path parameter.
				declared := map[string]bool{}
				params, _ := op["parameters"].([]any)
				for _, p := range params {
					pm, _ := p.(map[string]any)
					if pm["in"] == "path" {
						if pm["required"] != true {
							t.Errorf("%s: path parameter %v must be required", key, pm["name"])
						}
						declared[fmt.Sprint(pm["name"])] = true
					}
				}
				path := strings.SplitN(key, " ", 2)[1]
				for _, m := range pathParamRe.FindAllStringSubmatch(path, -1) {
					if !declared[m[1]] {
						t.Errorf("%s: path parameter {%s} is not declared", key, m[1])
					}
				}
			}

			var refs []string
			collectRefs(doc, &refs)
			for _, ref := range refs {
				if !resolvePointer(doc, ref) {
					t.Errorf("unresolvable $ref %q", ref)
				}
			}
		})
	}
}

func newTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "test-secret-key-openapi-coverage-0123456789abcdef"
	engine := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

// TestSpecsCoverEveryRoute fails when a plane router and its OpenAPI document disagree:
// a route without documentation, or documentation for a route that does not exist.
func TestSpecsCoverEveryRoute(t *testing.T) {
	engine := newTestEngine(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	routers := map[string]chi.Router{
		openapi.Delivery: delivery.NewRouter(engine, logger),
		openapi.Agent:    agent.NewRouter(engine, logger),
		openapi.Admin:    admin.NewRouter(engine, logger),
	}

	for _, plane := range planes {
		t.Run(plane, func(t *testing.T) {
			routes := map[string]bool{}
			err := chi.Walk(routers[plane], func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
				routes[strings.ToUpper(method)+" "+route] = true
				return nil
			})
			if err != nil {
				t.Fatalf("chi.Walk: %v", err)
			}
			documented := specOperations(loadSpec(t, plane))

			var undocumented, phantom []string
			for r := range routes {
				if documented[r] == nil {
					undocumented = append(undocumented, r)
				}
			}
			for d := range documented {
				if !routes[d] {
					phantom = append(phantom, d)
				}
			}
			sort.Strings(undocumented)
			sort.Strings(phantom)
			if len(undocumented) > 0 {
				t.Errorf("routes missing from internal/openapi/%s.json:\n  %s", plane, strings.Join(undocumented, "\n  "))
			}
			if len(phantom) > 0 {
				t.Errorf("internal/openapi/%s.json documents routes that do not exist:\n  %s", plane, strings.Join(phantom, "\n  "))
			}
		})
	}
}

func TestHandlerServesSpecWithETag(t *testing.T) {
	for _, plane := range planes {
		t.Run(plane, func(t *testing.T) {
			h := openapi.Handler(plane)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/openapi.json", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Fatalf("Content-Type = %q", ct)
			}
			want, _ := openapi.Spec(plane)
			if rec.Body.String() != string(want) {
				t.Fatal("served body differs from embedded spec")
			}
			etag := rec.Header().Get("ETag")
			if etag == "" {
				t.Fatal("missing ETag")
			}

			rec = httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
			req.Header.Set("If-None-Match", etag)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
				t.Fatalf("expected empty 304 for matching If-None-Match, got %d (%d bytes)", rec.Code, rec.Body.Len())
			}
		})
	}
	if _, err := openapi.Spec("unknown"); err == nil {
		t.Fatal("expected error for unknown plane")
	}
}
