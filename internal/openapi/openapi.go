// Package openapi embeds the hand-maintained OpenAPI 3.1 documents for the three planes and
// serves them read-only. The documents are kept in sync with the routers by the route coverage
// test in this package: adding, removing or renaming a route without updating the matching
// <plane>.json fails CI.
package openapi

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// Plane names, matching the embedded <plane>.json file names.
const (
	Delivery = "delivery"
	Agent    = "agent"
	Admin    = "admin"
)

//go:embed delivery.json agent.json admin.json
var files embed.FS

// Spec returns the raw OpenAPI JSON document for plane.
func Spec(plane string) ([]byte, error) {
	switch plane {
	case Delivery, Agent, Admin:
		return files.ReadFile(plane + ".json")
	default:
		return nil, fmt.Errorf("openapi: unknown plane %q", plane)
	}
}

// Handler serves plane's OpenAPI document as application/json with a strong ETag and
// If-None-Match support. It panics at construction if the plane is unknown, so a wiring
// mistake fails at startup rather than per request.
func Handler(plane string) http.HandlerFunc {
	doc, err := Spec(plane)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(doc)
	etag := `"sha256:` + hex.EncodeToString(sum[:]) + `"`
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "public, max-age=300")
		if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(doc)
	}
}

func etagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"))
		if candidate == "*" || candidate == etag {
			return true
		}
	}
	return false
}
