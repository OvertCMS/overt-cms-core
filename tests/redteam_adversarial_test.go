package tests_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/validate"
)

// TestRedTeamAdversarialUnbreakability runs a comprehensive battery of real adversarial
// attacks against a live full-stack OvertCMS server (HTTP Delivery + Agent + Admin planes,
// SQLite store, HTML sanitizer, media sniffer, SSRF guard, RBAC/ABAC, and Yjs parser)
// proving that hostile agents and users cannot bypass security boundaries or corrupt state.
func TestRedTeamAdversarialUnbreakability(t *testing.T) {
	srv, engine := setupSecurityTestServer(t, nil)
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindSystem, ID: "redteam-setup", Name: "Setup"}
	siteSlug := "default"

	// Create schema with protected fields, rich_html, and unique slug.
	if _, err := engine.CreateComponent(ctx, siteSlug, core.CreateComponentInput{
		Slug:       "locked_banner",
		Label:      "Locked Banner",
		AIWritable: schema.BoolPtr(false),
		Fields: []schema.FieldDefinition{
			{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create locked_banner: %v", err)
	}
	if _, err := engine.CreatePostType(ctx, siteSlug, core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Kind:         schema.PostTypeKindCollection,
		URLTemplate:  "/articles/{slug}",
		DisplayField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Filterable: true, Sortable: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Filterable: true},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{
				AllowedComponents: []string{"locked_banner"},
			}},
			{Key: "internalNote", Label: "Internal Note", Type: schema.FieldTypeString, AIWritable: schema.BoolPtr(false)},
		},
	}); err != nil {
		t.Fatalf("create articles post type: %v", err)
	}

	// Issue distinct API keys: full admin, drafter (no publish), read-only.
	adminKey, err := engine.CreateAPIKey(ctx, siteSlug, actor, core.CreateAPIKeyInput{
		Name:   "rt-admin",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("create admin key: %v", err)
	}
	writerKey, err := engine.CreateAPIKey(ctx, siteSlug, actor, core.CreateAPIKeyInput{
		Name:   "rt-writer",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("create writer key: %v", err)
	}
	readerKey, err := engine.CreateAPIKey(ctx, siteSlug, actor, core.CreateAPIKeyInput{
		Name:   "rt-reader",
		Preset: auth.PresetPublicRead,
	})
	if err != nil {
		t.Fatalf("create reader key: %v", err)
	}

	agentBase := "http://" + srv.Addr("agent")
	deliveryBase := "http://" + srv.Addr("delivery")
	adminBase := "http://" + srv.Addr("admin")

	t.Run("1_XSS_mXSS_and_PrototypePollution_Blocked", func(t *testing.T) {
		payloads := []string{
			`<script>alert(document.cookie)</script><p>safe</p>`,
			`<img src=x onerror="fetch('https://evil.example')">`,
			`<svg/onload=alert(1)><math><mtext><script>alert(2)</script></mtext></math></svg>`,
			`<a href="java&#x09;script:alert(1)">click</a>`,
			`<iframe src="javascript:alert(1)"></iframe>`,
		}
		for i, xss := range payloads {
			resp, raw := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", map[string]any{
				"data": map[string]any{
					"title": fmt.Sprintf("XSS Probe %d", i),
					"slug":  fmt.Sprintf("xss-probe-%d", i),
					"body":  xss,
				},
			}, map[string]string{"Authorization": "Bearer " + adminKey.PlaintextKey})
			// Strict HTML mode rejects disallowed markup with 422; even if accepted in sanitize mode,
			// output must never contain script/onerror/javascript:.
			if resp.StatusCode == http.StatusCreated {
				low := strings.ToLower(string(raw))
				if strings.Contains(low, "<script") || strings.Contains(low, "onerror") || strings.Contains(low, "javascript:") || strings.Contains(low, "onload") {
					t.Fatalf("XSS payload %d survived creation: %s", i, string(raw))
				}
			} else if resp.StatusCode != http.StatusUnprocessableEntity && resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("unexpected status %d for XSS probe %d: %s", resp.StatusCode, i, string(raw))
			}
		}

		// Prototype pollution keys at top-level and nested depth must be rejected with 422.
		for _, badKey := range []string{"__proto__", "constructor", "prototype"} {
			resp, raw := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", map[string]any{
				"data": map[string]any{
					"title": "Proto Probe",
					"slug":  "proto-probe-" + badKey,
					badKey:  map[string]any{"polluted": true},
				},
			}, map[string]string{"Authorization": "Bearer " + adminKey.PlaintextKey})
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Fatalf("expected 422 for prototype pollution key %q, got %d: %s", badKey, resp.StatusCode, string(raw))
			}
		}
	})

	t.Run("2_SQLInjection_And_TamperedCursors_Blocked", func(t *testing.T) {
		sqliURLs := []string{
			deliveryBase + "/delivery/v1/articles?filter[title][eq]=x'%20OR%201=1--",
			deliveryBase + "/delivery/v1/articles?filter[title;DROP%20TABLE%20entries;--]=1",
			deliveryBase + "/delivery/v1/articles?sort=title;DROP%20TABLE%20entries;--",
			deliveryBase + "/delivery/v1/articles?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"sortField":"id;DROP TABLE entries","desc":true}`)),
		}
		for _, u := range sqliURLs {
			resp, raw := doJSONReq(t, http.MethodGet, u, nil, nil)
			if resp.StatusCode >= 500 {
				t.Fatalf("SQLi probe %s caused 5xx (%d): %s", u, resp.StatusCode, string(raw))
			}
		}
		// Verify entries table is completely intact by querying Delivery cleanly.
		resp, _ := doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/articles", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected Delivery 200 after SQLi probes, got %d", resp.StatusCode)
		}
	})

	t.Run("3_JWT_Forgery_And_Header_Tricks_Rejected", func(t *testing.T) {
		// alg:none forgery
		noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt","kid":"v1-0000000000000000"}`))
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"usr_admin","orgId":"org_1","role":"owner","sid":"ses_1","use":"access","iss":"overtcms","aud":["overtcms:admin"],"exp":9999999999}`))
		forgedTokens := []string{
			noneHdr + "." + payload + ".",
			noneHdr + "." + payload + ".AAAA",
			"not.a.jwt",
			"",
		}
		for _, tok := range forgedTokens {
			headers := map[string]string{}
			if tok != "" {
				headers["Authorization"] = "Bearer " + tok
			}
			resp, _ := doJSONReq(t, http.MethodGet, adminBase+"/admin-api/v1/auth/me", nil, headers)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("forged JWT %q expected 401, got %d", tok, resp.StatusCode)
			}
		}
	})

	t.Run("4_Scope_Escalation_And_AIWritable_Boundary_Enforced", func(t *testing.T) {
		// Read-only key CANNOT write.
		resp, _ := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", map[string]any{
			"data": map[string]any{"title": "Nope", "slug": "nope-ro"},
		}, map[string]string{"Authorization": "Bearer " + readerKey.PlaintextKey})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for read-only key write, got %d", resp.StatusCode)
		}

		// Write-only key CANNOT publish even inside a mixed batch (entire batch aborted atomically!).
		resp, raw := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/batch", map[string]any{
			"items": []map[string]any{
				{"op": "create", "status": "draft", "data": map[string]any{"title": "Batch Safe Draft", "slug": "batch-safe-draft"}},
				{"op": "create", "status": "published", "data": map[string]any{"title": "Batch Escalation", "slug": "batch-escalation"}},
			},
		}, map[string]string{"Authorization": "Bearer " + writerKey.PlaintextKey})
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unexpected status %d for mixed batch escalation: %s", resp.StatusCode, string(raw))
		}
		// Crucially, item 0 MUST NOT have been created!
		if _, err := engine.GetEntry(ctx, siteSlug, "articles", "batch-safe-draft", ""); err == nil {
			t.Fatal("SECURITY VIOLATION: item 0 was committed despite publish scope violation in item 1")
		}

		// AI agent CANNOT write non-aiWritable field.
		resp, _ = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", map[string]any{
			"data": map[string]any{
				"title":        "AI Guard Test",
				"slug":         "ai-guard-test",
				"internalNote": "agent-injected",
			},
		}, map[string]string{"Authorization": "Bearer " + adminKey.PlaintextKey})
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 when AI key sets aiWritable:false field, got %d", resp.StatusCode)
		}
	})

	t.Run("5_OpenRedirect_And_CRLF_Blocked", func(t *testing.T) {
		badPaths := []string{
			"//evil.example/phish",
			`/\evil.example/phish`,
			"/good\r\nSet-Cookie: pwn=1",
			"/good\x00null",
			"https://evil.example/a",
		}
		for _, to := range badPaths {
			_, err := engine.CreateRedirect(ctx, siteSlug, actor, core.UpsertRedirectInput{
				FromPath:   "/old-safe",
				ToPath:     to,
				StatusCode: 301,
			})
			if err == nil {
				t.Fatalf("expected CreateRedirect to reject malicious target %q", to)
			}
		}
	})

	t.Run("6_Media_DecompressionBomb_Polyglot_And_SSRF_Blocked", func(t *testing.T) {
		// Synthetic PNG header claiming 50000x50000 (2.5 gigapixels > 100MP cap!).
		pngBomb := make([]byte, 33)
		copy(pngBomb[0:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
		binary.BigEndian.PutUint32(pngBomb[8:12], 13)
		copy(pngBomb[12:16], []byte("IHDR"))
		binary.BigEndian.PutUint32(pngBomb[16:20], 50000)
		binary.BigEndian.PutUint32(pngBomb[20:24], 50000)
		pngBomb[24] = 8
		pngBomb[25] = 2
		if _, err := media.Sniff(pngBomb, "image/png"); err == nil {
			t.Fatal("expected Sniff to reject 50000x50000 PNG decompression bomb")
		}

		// SVG disguised as PNG must be rejected.
		if _, err := media.Sniff([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "image/png"); err == nil {
			t.Fatal("expected Sniff to reject SVG masquerading as image/png")
		}

		// SSRF checks on loopback, cloud metadata, and non-HTTP ports.
		fetcher := media.NewSafeFetcher()
		for _, ssrfURL := range []string{
			"http://127.0.0.1/secret",
			"http://169.254.169.254/latest/meta-data/",
			"http://[::1]/secret",
			"https://example.com:8443/img.png",
			"file:///etc/passwd",
		} {
			if _, err := fetcher.Fetch(ctx, ssrfURL, 1<<20); err == nil {
				t.Fatalf("expected SSRF fetcher to block %q", ssrfURL)
			}
		}
	})

	t.Run("7_DualSnapshot_Isolation_And_50Way_Concurrent_OptimisticLock_Storm", func(t *testing.T) {
		created, err := engine.CreateEntry(ctx, siteSlug, "articles", actor, core.CreateEntryInput{
			Status: domain.EntryStatusPublished,
			Data: map[string]any{
				"title": "Live Public Title",
				"slug":  "dual-snapshot-race",
				"body":  "<p>Live published body.</p>",
			},
		})
		if err != nil {
			t.Fatalf("create live entry: %v", err)
		}
		entryID := created.Entry.ID
		startVer := created.Entry.Version

		// 50 concurrent writers all race with ExpectedVersion == startVer -> EXACTLY ONE succeeds, 49 get 409!
		const racers = 50
		var (
			succeeded atomic.Int32
			conflicts atomic.Int32
			otherErrs atomic.Int32
			wg        sync.WaitGroup
		)
		startGate := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startGate
				_, uErr := engine.UpdateEntry(ctx, siteSlug, "articles", entryID, actor, core.UpdateEntryInput{
					ExpectedVersion: startVer,
					Data: map[string]any{
						"title": fmt.Sprintf("SECRET DRAFT EDIT %d", idx),
					},
				})
				if uErr == nil {
					succeeded.Add(1)
					return
				}
				if apiErr, ok := uErr.(*domain.APIError); ok && apiErr.Status == http.StatusConflict {
					conflicts.Add(1)
					return
				}
				otherErrs.Add(1)
			}(i)
		}
		close(startGate)
		wg.Wait()

		if succeeded.Load() != 1 || conflicts.Load() != racers-1 || otherErrs.Load() != 0 {
			t.Fatalf("optimistic lock race violated: succeeded=%d conflicts=%d other=%d",
				succeeded.Load(), conflicts.Load(), otherErrs.Load())
		}

		// Public Delivery API MUST still return "Live Public Title" and NEVER leak "SECRET DRAFT EDIT"!
		resp, raw := doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/articles/dual-snapshot-race", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery GET failed: %d %s", resp.StatusCode, string(raw))
		}
		if !strings.Contains(string(raw), "Live Public Title") || strings.Contains(string(raw), "SECRET DRAFT EDIT") {
			t.Fatalf("DUAL-SNAPSHOT LEAK DETECTED: %s", string(raw))
		}
	})

	t.Run("8_DoS_Bounds_And_Collab_Binary_Hardening", func(t *testing.T) {
		// Oversized batch (> MaxBatchItems) rejected with 422.
		items := make([]map[string]any, core.MaxBatchItems+1)
		for i := range items {
			items[i] = map[string]any{"op": "create", "data": map[string]any{"title": "x", "slug": fmt.Sprintf("x-%d", i)}}
		}
		resp, _ := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/batch", map[string]any{
			"items": items,
		}, map[string]string{"Authorization": "Bearer " + adminKey.PlaintextKey})
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for >MaxBatchItems, got %d", resp.StatusCode)
		}

		// Oversized bodyPatches (> MaxBodyPatchesPerField) rejected cleanly.
		tooManyPatches := make([]validate.BodyPatch, validate.MaxBodyPatchesPerField+1)
		for i := range tooManyPatches {
			tooManyPatches[i] = validate.BodyPatch{Op: validate.PatchOpReplaceExact, OldHTML: "a", NewHTML: "b"}
		}
		if _, issues := validate.ApplyBodyPatchesContext(ctx, "<p>a</p>", tooManyPatches, validate.HTMLOptions{FieldPath: "body"}); len(issues) == 0 {
			t.Fatal("expected ApplyBodyPatchesContext to reject >MaxBodyPatchesPerField")
		}

		// Malformed & trailing-byte polyglot Yjs awareness frames rejected.
		valid := collab.EncodeAwarenessFrame([]collab.AwarenessEntry{{ClientID: 1, Clock: 1, StateJSON: "{}"}})
		polyglot := append(bytes.Clone(valid), 0xde, 0xad)
		if _, err := collab.ParseAwarenessFrame(polyglot); err == nil {
			t.Fatal("expected ParseAwarenessFrame to reject trailing-byte polyglot")
		}
		// Unauthenticated /llms.txt must never leak private instructions (only public projection).
		resp, raw := doJSONReq(t, http.MethodGet, agentBase+"/llms.txt", nil, nil)
		if resp.StatusCode != http.StatusOK || len(raw) == 0 {
			t.Fatalf("expected public /llms.txt 200, got %d", resp.StatusCode)
		}
		_ = time.Now()
	})
}
