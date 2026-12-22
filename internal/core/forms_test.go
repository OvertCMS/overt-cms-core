package core_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestFormsSchemalessLifecycleAndExport(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-owner", Name: "Owner"}

	// 1. Create a completely schemaless form bucket (zero field definitions).
	form, err := eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug:        "contact",
		Name:        "Contact Us",
		Description: "General inbound messages",
		Settings: domain.FormSettings{
			RateLimitPerMinute: 60,
			MaxSubmissions:     3,
		},
	})
	if err != nil {
		t.Fatalf("CreateForm: %v", err)
	}
	if form.Slug != "contact" || form.Status != domain.FormStatusActive || form.Version != 1 {
		t.Fatalf("unexpected form: %+v", form)
	}

	// 2. Submit arbitrary flat fields (including string arrays, formula cell, and formula header key).
	sub1, _, err := eng.SubmitForm(ctx, "default", "contact", core.SubmitFormInput{
		Data: map[string]any{
			"name":                     "Ada Lovelace",
			"email":                    "ada@example.com",
			"dept":                     "R&D",
			"topics[]":                 "enterprise",
			"message":                  "=CMD|' /C calc'!A0",
			"=HYPERLINK(\"http://x\")": "bad-header",
			"_pageUrl":                 "https://example.com/contact",
			"_locale":                  "en",
			"_gotcha":                  false, // JSON boolean false must NOT trigger honeypot (M11).
		},
		ClientIP:       "203.0.113.10",
		Source:         "json",
		ContentType:    "application/json",
		IdempotencyKey: "idem-1",
	})
	if err != nil {
		t.Fatalf("SubmitForm 1: %v", err)
	}
	if sub1.Duplicate || sub1.Submission.Status != domain.FormSubmissionStatusNew {
		t.Fatalf("unexpected sub1: %+v", sub1)
	}
	if sub1.Submission.Meta.PageURL != "https://example.com/contact" || sub1.Submission.Meta.Locale != "en" {
		t.Fatalf("expected reserved meta extracted, got %+v", sub1.Submission.Meta)
	}
	if _, leaked := sub1.Submission.Data["_pageUrl"]; leaked {
		t.Fatalf("reserved _pageUrl should not remain in data")
	}

	// 3. Replaying the same Idempotency-Key with matching data returns duplicate;
	// reusing it with DIFFERENT data returns 409 idempotency_key_conflict (M10).
	dup1, _, err := eng.SubmitForm(ctx, "default", "contact", core.SubmitFormInput{
		Data: map[string]any{
			"name":                     "Ada Lovelace",
			"email":                    "ada@example.com",
			"dept":                     "R&D",
			"topics[]":                 "enterprise",
			"message":                  "=CMD|' /C calc'!A0",
			"=HYPERLINK(\"http://x\")": "bad-header",
		},
		ClientIP:       "203.0.113.10",
		IdempotencyKey: "idem-1",
	})
	if err != nil {
		t.Fatalf("SubmitForm idempotent replay: %v", err)
	}
	if !dup1.Duplicate || dup1.Submission.ID != sub1.Submission.ID {
		t.Fatalf("expected idempotent duplicate %s, got %+v", sub1.Submission.ID, dup1)
	}
	_, _, err = eng.SubmitForm(ctx, "default", "contact", core.SubmitFormInput{
		Data:           map[string]any{"name": "Different Person"},
		ClientIP:       "203.0.113.10",
		IdempotencyKey: "idem-1",
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "idempotency_key_conflict" {
		t.Fatalf("expected idempotency_key_conflict on mismatched payload, got %v", err)
	}

	// 4. Honeypot submission is silently captured as spam, skips webhook outbox, and does not consume maxSubmissions.
	spamRes, _, err := eng.SubmitForm(ctx, "default", "contact", core.SubmitFormInput{
		Data: map[string]any{
			"name":    "Bot",
			"email":   "bot@spam.test",
			"_gotcha": "i am a bot",
		},
		ClientIP: "203.0.113.11",
	})
	if err != nil {
		t.Fatalf("SubmitForm honeypot: %v", err)
	}
	if spamRes.Submission.Status != domain.FormSubmissionStatusSpam || spamRes.Submission.Meta.SpamReason != "honeypot" {
		t.Fatalf("expected honeypot spam status, got %+v", spamRes.Submission)
	}

	// 5. Submit two more legitimate rows with different extra keys to hit maxSubmissions=3 (spam doesn't count).
	for i, email := range []string{"grace@example.com", "alan@example.com"} {
		_, _, err := eng.SubmitForm(ctx, "default", "contact", core.SubmitFormInput{
			Data: map[string]any{
				"name":    email,
				"email":   email,
				"company": "Lab " + string(rune('A'+i)),
			},
			ClientIP: "203.0.113.20",
		})
		if err != nil {
			t.Fatalf("SubmitForm %d: %v", i+2, err)
		}
	}

	// 4th non-spam submission must be rejected by maxSubmissions=3.
	_, _, err = eng.SubmitForm(ctx, "default", "contact", core.SubmitFormInput{
		Data:     map[string]any{"name": "Overflow", "email": "over@example.com"},
		ClientIP: "203.0.113.21",
	})
	if !errors.As(err, &apiErr) || apiErr.Code != "form_submission_limit_reached" {
		t.Fatalf("expected form_submission_limit_reached, got %v", err)
	}

	// 6. Verify outbox emitted form.submitted ONLY for the 3 non-spam submissions AND with ZERO SurrogateKeys (H6).
	due, err := eng.Store().Outbox().ListDue(ctx, time.Now().UTC().Add(time.Minute), 50)
	if err != nil {
		t.Fatalf("ListDue outbox: %v", err)
	}
	submittedEvents := 0
	for _, ev := range due {
		if ev.EventType == domain.EventFormSubmitted {
			submittedEvents++
			if ev.ResourceID == spamRes.Submission.ID {
				t.Fatalf("spam submission must never emit form.submitted outbox event")
			}
			if len(ev.SurrogateKeys) != 0 {
				t.Fatalf("form.submitted MUST NOT carry cache surrogate keys (H6), got %v", ev.SurrogateKeys)
			}
		}
	}
	if submittedEvents != 3 {
		t.Fatalf("expected 3 form.submitted outbox events, got %d", submittedEvents)
	}

	// 7. Verify R&D search (M16), keyset pagination, discovered keys, update, and bulk ops.
	rdRes, err := eng.ListFormSubmissions(ctx, "default", "contact", core.FormSubmissionsFilter{Query: "R&D"})
	if err != nil || len(rdRes.Submissions) != 1 || rdRes.Submissions[0].ID != sub1.Submission.ID {
		t.Fatalf("expected R&D search to find sub1, got len=%d err=%v", len(rdRes.Submissions), err)
	}
	metaKeyRes, err := eng.ListFormSubmissions(ctx, "default", "contact", core.FormSubmissionsFilter{Query: "contentType"})
	if err != nil || len(metaKeyRes.Submissions) != 0 {
		t.Fatalf("search must not match meta_json key names, got %d", len(metaKeyRes.Submissions))
	}

	page1, err := eng.ListFormSubmissions(ctx, "default", "contact", core.FormSubmissionsFilter{Limit: 2})
	if err != nil {
		t.Fatalf("ListFormSubmissions page 1: %v", err)
	}
	if len(page1.Submissions) != 2 || !page1.HasMore || page1.NextCursor == "" {
		t.Fatalf("unexpected page1: len=%d hasMore=%v", len(page1.Submissions), page1.HasMore)
	}
	if page1.Counts.Total != 4 || page1.Counts.New != 3 || page1.Counts.Spam != 1 {
		t.Fatalf("unexpected counts: %+v", page1.Counts)
	}

	readStatus := domain.FormSubmissionStatusRead
	starred := true
	notes := "VIP lead"
	updatedSub, err := eng.UpdateFormSubmission(ctx, "default", "contact", sub1.Submission.ID, actor, core.UpdateFormSubmissionInput{
		Status:  &readStatus,
		Starred: &starred,
		Notes:   &notes,
	})
	if err != nil {
		t.Fatalf("UpdateFormSubmission: %v", err)
	}
	if updatedSub.Status != domain.FormSubmissionStatusRead || !updatedSub.Starred || updatedSub.Notes != "VIP lead" {
		t.Fatalf("unexpected updatedSub: %+v", updatedSub)
	}

	// 8. Verify CSV formula-injection defense on BOTH headers (M5) and cells + JSON export.
	var csvBuf bytes.Buffer
	if err := eng.ExportFormSubmissions(ctx, "default", "contact", "csv", core.FormSubmissionsFilter{}, &csvBuf); err != nil {
		t.Fatalf("ExportFormSubmissions csv: %v", err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatalf("parse exported CSV: %v", err)
	}
	if len(rows) != 5 {
		t.Fatalf("expected 5 CSV rows, got %d", len(rows))
	}
	foundEscapedHeader := false
	for _, h := range rows[0] {
		if h == "'=HYPERLINK(\"http://x\")" {
			foundEscapedHeader = true
		}
		if strings.HasPrefix(h, "=HYPERLINK") {
			t.Fatalf("unescaped CSV formula header detected: %q", h)
		}
	}
	if !foundEscapedHeader {
		t.Fatalf("expected formula header to be single-quote escaped in CSV: %v", rows[0])
	}
	foundEscapedFormula := false
	for _, r := range rows[1:] {
		for _, cell := range r {
			if cell == "'=CMD|' /C calc'!A0" {
				foundEscapedFormula = true
			}
			if strings.HasPrefix(cell, "=CMD") {
				t.Fatalf("unescaped CSV formula cell detected: %q", cell)
			}
		}
	}
	if !foundEscapedFormula {
		t.Fatalf("expected formula cell to be single-quote escaped in CSV")
	}
}

func TestFormsAuditHardeningRegressions(t *testing.T) {
	eng := newTestEngine(t)
	ctx := context.Background()
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-owner", Name: "Owner"}

	// H4: Creating a CAPTCHA form without captchaSecret must be rejected.
	_, err := eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug: "no-secret",
		Name: "No Secret",
		Settings: domain.FormSettings{
			CaptchaProvider: domain.FormCaptchaTurnstile,
			CaptchaSiteKey:  "site-key",
		},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "captcha_secret_required" {
		t.Fatalf("expected captcha_secret_required, got %v", err)
	}

	// M11: Honeypot matching a declared field key must be rejected.
	_, err = eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug:   "hp-collision",
		Name:   "Collision",
		Fields: []domain.FormField{{Key: "email", Type: domain.FormFieldTypeEmail}},
		Settings: domain.FormSettings{
			HoneypotField: "email",
		},
	})
	if !errors.As(err, &apiErr) || apiErr.Code != "honeypot_field_collision" {
		t.Fatalf("expected honeypot_field_collision, got %v", err)
	}

	// Set up mock CAPTCHA server to verify M14 (field validation runs BEFORE CAPTCHA) & 503 vs 422.
	var captchaCalls atomic.Int32
	captchaMode := "ok"
	captchaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captchaCalls.Add(1)
		switch captchaMode {
		case "ok":
			_, _ = io.WriteString(w, `{"success":true}`)
		case "fail":
			_, _ = io.WriteString(w, `{"success":false}`)
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `upstream error`)
		}
	}))
	defer captchaSrv.Close()
	eng.SetFormCaptchaClient(captchaSrv.Client(), map[string]string{
		domain.FormCaptchaTurnstile: captchaSrv.URL,
	})

	form, err := eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug: "protected",
		Name: "Protected Form",
		Fields: []domain.FormField{
			{Key: "email", Type: domain.FormFieldTypeEmail, Required: true},
			{Key: "terms", Type: domain.FormFieldTypeBoolean, Required: true},
			{Key: "age", Type: domain.FormFieldTypeNumber},
			{Key: "tags", Type: domain.FormFieldTypeMultiSelect, Options: []string{"a", "b"}},
			{Key: "meta", Type: domain.FormFieldTypeJSON},
		},
		Settings: domain.FormSettings{
			RequireAPIKey:      false,
			AllowedOrigins:     []string{"https://example.com:443"},
			CaptchaProvider:    domain.FormCaptchaTurnstile,
			CaptchaSiteKey:     "site-key",
			NotifyEmails:       []string{"alerts@example.com"},
			RateLimitPerMinute: 60,
		},
		CaptchaSecret: "turnstile-secret-123",
	})
	if err != nil {
		t.Fatalf("CreateForm protected: %v", err)
	}

	// H5: Partial PATCH of successMessage must preserve allowedOrigins, captchaProvider, notifyEmails.
	msg := "Updated thanks!"
	patched, err := eng.UpdateForm(ctx, "default", form.ID, actor, core.UpdateFormInput{
		Settings: &domain.FormSettingsPatch{SuccessMessage: &msg},
	})
	if err != nil {
		t.Fatalf("UpdateForm partial patch: %v", err)
	}
	if patched.Settings.SuccessMessage != msg ||
		patched.Settings.CaptchaProvider != domain.FormCaptchaTurnstile ||
		len(patched.Settings.AllowedOrigins) != 1 ||
		patched.Settings.AllowedOrigins[0] != "https://example.com" ||
		len(patched.Settings.NotifyEmails) != 1 {
		t.Fatalf("H5 regression: partial PATCH clobbered settings: %+v", patched.Settings)
	}

	// H1: Non-finite / oversized number 1e999 is rejected cleanly with 422 invalid_number.
	_, _, err = eng.SubmitForm(ctx, "default", "protected", core.SubmitFormInput{
		Data:     map[string]any{"email": "a@b.com", "terms": true, "age": json.Number("1e999"), "_captchaToken": "tok"},
		ClientIP: "198.51.100.1",
	})
	if !errors.As(err, &apiErr) || apiErr.Code != "invalid_number" {
		t.Fatalf("H1 regression: expected invalid_number for 1e999, got %v", err)
	}

	// M14 + Low validation: required boolean=false, number="NaN", multi_select=5 fail BEFORE CAPTCHA is called!
	beforeCalls := captchaCalls.Load()
	_, _, err = eng.SubmitForm(ctx, "default", "protected", core.SubmitFormInput{
		Data:     map[string]any{"email": "a@b.com", "terms": false, "age": "NaN", "tags": 5, "_captchaToken": "tok"},
		ClientIP: "198.51.100.2",
	})
	if !errors.As(err, &apiErr) || apiErr.Code != "validation_failed" || len(apiErr.Issues) < 3 {
		t.Fatalf("expected 3 validation issues, got %v", err)
	}
	if captchaCalls.Load() != beforeCalls {
		t.Fatalf("M14 regression: CAPTCHA should not be called when field validation fails")
	}

	// CAPTCHA 500 -> 503 captcha_unavailable; CAPTCHA success=false -> 422 captcha_failed; success=true + json object -> 201!
	captchaMode = "500"
	_, _, err = eng.SubmitForm(ctx, "default", "protected", core.SubmitFormInput{
		Data:     map[string]any{"email": "a@b.com", "terms": true, "meta": map[string]any{"plan": "pro"}, "_captchaToken": "tok"},
		ClientIP: "198.51.100.3",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "captcha_unavailable" {
		t.Fatalf("expected 503 captcha_unavailable, got %v", err)
	}
	captchaMode = "fail"
	_, _, err = eng.SubmitForm(ctx, "default", "protected", core.SubmitFormInput{
		Data:     map[string]any{"email": "a@b.com", "terms": true, "_captchaToken": "bad"},
		ClientIP: "198.51.100.3",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "captcha_failed" {
		t.Fatalf("expected 422 captcha_failed, got %v", err)
	}
	captchaMode = "ok"
	res, _, err := eng.SubmitForm(ctx, "default", "protected", core.SubmitFormInput{
		Data:     map[string]any{"email": "a@b.com", "terms": true, "meta": map[string]any{"plan": "pro"}, "_captchaToken": "good"},
		ClientIP: "198.51.100.3",
	})
	if err != nil || res.Submission == nil {
		t.Fatalf("expected valid json-object + captcha submission to succeed, got %v", err)
	}

	// H4 Portable import: strips captchaSecret, emits import warning, and target form fails closed with 503 until reconfigured.
	var archive bytes.Buffer
	if _, err := eng.ExportSiteNDJSON(ctx, "default", &archive); err != nil {
		t.Fatalf("ExportSiteNDJSON: %v", err)
	}
	if strings.Contains(archive.String(), "turnstile-secret-123") {
		t.Fatalf("portable export leaked captchaSecret")
	}
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Slug: "clone", Name: "Clone"}); err != nil {
		t.Fatalf("CreateSite clone: %v", err)
	}
	impSum, err := eng.ImportSiteNDJSON(ctx, "clone", bytes.NewReader(archive.Bytes()), false)
	if err != nil {
		t.Fatalf("ImportSiteNDJSON: %v", err)
	}
	if len(impSum.Warnings) == 0 {
		t.Fatalf("H4: expected import warning for CAPTCHA form without secret")
	}
	_, _, err = eng.SubmitForm(ctx, "clone", "protected", core.SubmitFormInput{
		Data:     map[string]any{"email": "a@b.com", "terms": true, "_captchaToken": "good"},
		ClientIP: "198.51.100.4",
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "captcha_not_configured" {
		t.Fatalf("H4 regression: expected 503 captcha_not_configured on imported form, got %v", err)
	}
}

func TestFormsConcurrencyIPv6TimeTrapAndSecretRotation(t *testing.T) {
	ctx := context.Background()
	dbPath := t.TempDir() + "/rot.db"
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	oldKey := "old-secret-key-0123456789abcdef0123456789abcdef"
	newKey := "new-secret-key-fedcba9876543210fedcba9876543210"
	cfg1 := config.Default()
	cfg1.SecretKey = oldKey
	eng1 := core.NewEngine(st, cfg1, nil)
	if _, _, err := eng1.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-owner", Name: "Owner"}

	// Create form under oldKey with CAPTCHA secret and minSubmitMs.
	_, err = eng1.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug: "rot-form",
		Name: "Rotation Form",
		Settings: domain.FormSettings{
			CaptchaProvider:    domain.FormCaptchaTurnstile,
			CaptchaSiteKey:     "site-key",
			MinSubmitMs:        2000,
			RateLimitPerMinute: 60,
		},
		CaptchaSecret: "secret-to-rotate",
	})
	if err != nil {
		t.Fatalf("CreateForm: %v", err)
	}
	// Issue submitToken under oldKey before rotation.
	pubOld, _, err := eng1.GetPublicForm(ctx, "default", "rot-form", "198.51.100.9")
	if err != nil || pubOld.SubmitToken == "" {
		t.Fatalf("GetPublicForm: %v", err)
	}
	_ = eng1.Close()

	// H3 + M4: Rotate secret key with previousSecretKey set; CAPTCHA secret rotates & old submitToken validates!
	cfg2 := config.Default()
	cfg2.SecretKey = newKey
	cfg2.PreviousSecretKey = oldKey
	eng2 := core.NewEngine(st, cfg2, nil)
	defer func() { _ = eng2.Close() }()

	rotSum, err := eng2.RotateEncryptedSecrets(ctx)
	if err != nil {
		t.Fatalf("RotateEncryptedSecrets: %v", err)
	}
	if rotSum.FormCaptchaSecretsRotated != 1 {
		t.Fatalf("H3 regression: expected FormCaptchaSecretsRotated=1, got %+v", rotSum)
	}

	// M4: Missing _token when minSubmitMs > 0 is flagged spam (missing_token), not bypassed!
	noTokRes, _, err := eng2.SubmitForm(ctx, "default", "rot-form", core.SubmitFormInput{
		Data:     map[string]any{"name": "Bot Without Token"},
		ClientIP: "198.51.100.10",
	})
	if err != nil {
		t.Fatalf("SubmitForm no token: %v", err)
	}
	if noTokRes.Submission.Status != domain.FormSubmissionStatusSpam || noTokRes.Submission.Meta.SpamReason != "missing_token" {
		t.Fatalf("M4 regression: expected missing_token spam, got %+v", noTokRes.Submission)
	}

	// M4: Token issued under oldKey is still recognized as valid (and flagged too_fast since < 2000ms).
	oldTokRes, _, err := eng2.SubmitForm(ctx, "default", "rot-form", core.SubmitFormInput{
		Data:     map[string]any{"name": "Fast User", "_token": pubOld.SubmitToken},
		ClientIP: "198.51.100.11",
	})
	if err != nil {
		t.Fatalf("SubmitForm old token: %v", err)
	}
	if oldTokRes.Submission.Status != domain.FormSubmissionStatusSpam || oldTokRes.Submission.Meta.SpamReason != "too_fast" {
		t.Fatalf("M4 regression: expected old-key token to verify and trigger too_fast, got %+v", oldTokRes.Submission)
	}

	// H8: IPv6 clients in the same /64 MUST share the rate limit!
	_, err = eng2.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug:     "v6-limit",
		Name:     "IPv6 Limit",
		Settings: domain.FormSettings{RateLimitPerMinute: 2},
	})
	if err != nil {
		t.Fatalf("CreateForm v6-limit: %v", err)
	}
	acceptedV6 := 0
	for i := 1; i <= 6; i++ {
		_, _, err := eng2.SubmitForm(ctx, "default", "v6-limit", core.SubmitFormInput{
			Data:     map[string]any{"seq": i},
			ClientIP: fmt.Sprintf("2001:db8:abcd:1234::%x", i),
		})
		if err == nil {
			acceptedV6++
		}
	}
	if acceptedV6 != 2 {
		t.Fatalf("H8 regression: expected exactly 2 accepted from one IPv6 /64, got %d", acceptedV6)
	}

	// M6: Concurrent maxSubmissions cap (30 goroutines against cap=5 -> exactly 5 stored!).
	_, err = eng2.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug:     "capped",
		Name:     "Capped",
		Settings: domain.FormSettings{MaxSubmissions: 5, RateLimitPerMinute: 600},
	})
	if err != nil {
		t.Fatalf("CreateForm capped: %v", err)
	}
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, err := eng2.SubmitForm(ctx, "default", "capped", core.SubmitFormInput{
				Data:     map[string]any{"worker": idx},
				ClientIP: fmt.Sprintf("198.51.100.%d", idx+1),
			})
			if err == nil {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if okCount.Load() != 5 {
		t.Fatalf("M6 regression: expected exactly 5 accepted under concurrency, got %d", okCount.Load())
	}

	// M7: Retry after spam (e.g. honeypot/too_fast) is NOT dropped as a duplicate of the spam row.
	_, err = eng2.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug:     "retry-after-spam",
		Name:     "Retry",
		Settings: domain.FormSettings{RateLimitPerMinute: 60},
	})
	if err != nil {
		t.Fatalf("CreateForm retry-after-spam: %v", err)
	}
	_, _, err = eng2.SubmitForm(ctx, "default", "retry-after-spam", core.SubmitFormInput{
		Data:     map[string]any{"rsvp": "yes", "_gotcha": "accidental"},
		ClientIP: "198.51.100.77",
	})
	if err != nil {
		t.Fatalf("spam submit: %v", err)
	}
	realRetry, _, err := eng2.SubmitForm(ctx, "default", "retry-after-spam", core.SubmitFormInput{
		Data:     map[string]any{"rsvp": "yes"},
		ClientIP: "198.51.100.77",
	})
	if err != nil || realRetry.Duplicate || realRetry.Submission.Status != domain.FormSubmissionStatusNew {
		t.Fatalf("M7 regression: retry after spam should create new submission, got dup=%v status=%v err=%v", realRetry.Duplicate, realRetry.Submission.Status, err)
	}

	// Verify API key site isolation & scope check (H2) cleanly at Core layer too.
	_, err = eng2.CreateSite(ctx, core.CreateSiteInput{Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatalf("CreateSite other: %v", err)
	}
	_, err = eng2.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug:     "key-only",
		Name:     "Key Only",
		Settings: domain.FormSettings{RequireAPIKey: true},
	})
	if err != nil {
		t.Fatalf("CreateForm key-only: %v", err)
	}
	otherKeyRes, err := eng2.CreateAPIKey(ctx, "other", actor, core.CreateAPIKeyInput{Name: "Other Key", Preset: auth.PresetAgentPublisher})
	if err != nil {
		t.Fatalf("CreateAPIKey other: %v", err)
	}
	pubKeyRes, err := eng2.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{Name: "Public Key", Preset: auth.PresetPublicRead})
	if err != nil {
		t.Fatalf("CreateAPIKey public: %v", err)
	}
	goodKeyRes, err := eng2.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{Name: "Submit Key", Preset: auth.PresetAgentPublisher})
	if err != nil {
		t.Fatalf("CreateAPIKey good: %v", err)
	}
	var apiErr *domain.APIError
	if _, _, err := eng2.SubmitForm(ctx, "default", "key-only", core.SubmitFormInput{Data: map[string]any{"x": "1"}, APIKey: otherKeyRes.APIKey}); !errors.As(err, &apiErr) || apiErr.Code != "site_mismatch" {
		t.Fatalf("H2 regression: wrong-site key must fail with site_mismatch, got %v", err)
	}
	if _, _, err := eng2.SubmitForm(ctx, "default", "key-only", core.SubmitFormInput{Data: map[string]any{"x": "1"}, APIKey: pubKeyRes.APIKey}); !errors.As(err, &apiErr) || apiErr.Code != "insufficient_scope" {
		t.Fatalf("H2 regression: public_read key must fail with insufficient_scope, got %v", err)
	}
	if _, _, err := eng2.SubmitForm(ctx, "default", "key-only", core.SubmitFormInput{Data: map[string]any{"x": "1"}, APIKey: goodKeyRes.APIKey}); err != nil {
		t.Fatalf("expected valid same-site forms:submit key to succeed, got %v", err)
	}
}

func TestFormsIdempotencyRetriesAndPublicKeyRateLimit(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-admin", Name: "Admin"}

	// 1. Safe Idempotency-Key retries under strictFields (undeclared field stripped) AND client IP change.
	_, err := eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug: "strict-idem",
		Name: "Strict Idem",
		Fields: []domain.FormField{
			{Key: "email", Type: domain.FormFieldTypeEmail, Required: true},
		},
		Settings: domain.FormSettings{
			StrictFields:       true,
			RateLimitPerMinute: 60,
		},
	})
	if err != nil {
		t.Fatalf("CreateForm strict-idem: %v", err)
	}

	first, _, err := eng.SubmitForm(ctx, "default", "strict-idem", core.SubmitFormInput{
		Data:           map[string]any{"email": "user@example.com", "utm": "spring"},
		ClientIP:       "198.51.100.1",
		IdempotencyKey: "retry-key-1",
	})
	if err != nil || first.Duplicate {
		t.Fatalf("initial submit failed: res=%+v err=%v", first, err)
	}
	if _, hasUTM := first.Submission.Data["utm"]; hasUTM {
		t.Fatalf("expected strictFields to strip utm, got %+v", first.Submission.Data)
	}

	// Retry 1a: identical payload (still containing undeclared utm) from same IP -> 200 duplicate (NOT 409).
	retrySameIP, _, err := eng.SubmitForm(ctx, "default", "strict-idem", core.SubmitFormInput{
		Data:           map[string]any{"email": "user@example.com", "utm": "spring"},
		ClientIP:       "198.51.100.1",
		IdempotencyKey: "retry-key-1",
	})
	if err != nil || !retrySameIP.Duplicate || retrySameIP.Submission.ID != first.Submission.ID {
		t.Fatalf("strictFields Idempotency-Key retry failed: res=%+v err=%v", retrySameIP, err)
	}

	// Retry 1b: identical payload from a DIFFERENT IP (mobile handoff / rotating proxy) -> 200 duplicate (NOT 409).
	retryNewIP, _, err := eng.SubmitForm(ctx, "default", "strict-idem", core.SubmitFormInput{
		Data:           map[string]any{"email": "user@example.com", "utm": "spring"},
		ClientIP:       "203.0.113.42",
		IdempotencyKey: "retry-key-1",
	})
	if err != nil || !retryNewIP.Duplicate || retryNewIP.Submission.ID != first.Submission.ID {
		t.Fatalf("IP-change Idempotency-Key retry failed: res=%+v err=%v", retryNewIP, err)
	}

	// Retry 1c: DIFFERENT payload with same Idempotency-Key -> 409 idempotency_key_conflict.
	var apiErr *domain.APIError
	if _, _, err := eng.SubmitForm(ctx, "default", "strict-idem", core.SubmitFormInput{
		Data:           map[string]any{"email": "other@example.com", "utm": "spring"},
		ClientIP:       "203.0.113.42",
		IdempotencyKey: "retry-key-1",
	}); !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != "idempotency_key_conflict" {
		t.Fatalf("expected 409 idempotency_key_conflict on mismatched payload, got %v", err)
	}

	// 2. Spam-flagged attempt with Idempotency-Key MUST NOT shadow a real retry using the same key.
	_, err = eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug: "spam-idem",
		Name: "Spam Idem",
		Settings: domain.FormSettings{
			MinSubmitMs:        200,
			RateLimitPerMinute: 60,
		},
	})
	if err != nil {
		t.Fatalf("CreateForm spam-idem: %v", err)
	}
	pubSpam, _, err := eng.GetPublicForm(ctx, "default", "spam-idem", "198.51.100.5")
	if err != nil {
		t.Fatalf("GetPublicForm spam-idem: %v", err)
	}
	// First attempt: missing _token -> stored as spam, MUST NOT consume Idempotency-Key.
	spamRes, _, err := eng.SubmitForm(ctx, "default", "spam-idem", core.SubmitFormInput{
		Data:           map[string]any{"msg": "hello"},
		ClientIP:       "198.51.100.5",
		IdempotencyKey: "spam-retry-key",
	})
	if err != nil || spamRes.Submission.Status != domain.FormSubmissionStatusSpam {
		t.Fatalf("expected initial attempt to be flagged spam, got res=%+v err=%v", spamRes, err)
	}
	// Wait past minSubmitMs and retry with valid _token + SAME Idempotency-Key -> real new submission saved!
	time.Sleep(220 * time.Millisecond)
	realRes, _, err := eng.SubmitForm(ctx, "default", "spam-idem", core.SubmitFormInput{
		Data:           map[string]any{"msg": "hello", "_token": pubSpam.SubmitToken},
		ClientIP:       "198.51.100.5",
		IdempotencyKey: "spam-retry-key",
	})
	if err != nil || realRes.Duplicate || realRes.Submission.Status != domain.FormSubmissionStatusNew {
		t.Fatalf("retry after spam with same Idempotency-Key should save real submission, got res=%+v err=%v", realRes, err)
	}
	if realRes.Submission.ID == spamRes.Submission.ID {
		t.Fatalf("retry after spam replayed spam submission ID %s", spamRes.Submission.ID)
	}

	// 3. Site API key on a PUBLIC form (requireApiKey: false) MUST still obey both key and form rate limits.
	_, err = eng.CreateForm(ctx, "default", actor, core.CreateFormInput{
		Slug: "pub-limited",
		Name: "Public Limited",
		Settings: domain.FormSettings{
			RequireAPIKey:      false,
			RateLimitPerMinute: 2,
		},
	})
	if err != nil {
		t.Fatalf("CreateForm pub-limited: %v", err)
	}
	highRPMKey, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{
		Name:         "Site Key High RPM",
		Preset:       auth.PresetAgentPublisher,
		RateLimitRPM: 10,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey highRPMKey: %v", err)
	}
	// Same IP with high-RPM key: per-form limit (2/min) MUST still cap at 2.
	acceptedSameIP := 0
	for i := 0; i < 6; i++ {
		_, _, err := eng.SubmitForm(ctx, "default", "pub-limited", core.SubmitFormInput{
			Data:     map[string]any{"n": i},
			ClientIP: "198.51.100.90",
			APIKey:   highRPMKey.APIKey,
		})
		if err == nil {
			acceptedSameIP++
		}
	}
	if acceptedSameIP != 2 {
		t.Fatalf("site key on public form bypassed per-form rate limit: expected 2 accepted, got %d", acceptedSameIP)
	}

	lowRPMKey, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{
		Name:         "Site Key Low RPM",
		Preset:       auth.PresetAgentPublisher,
		RateLimitRPM: 3,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey lowRPMKey: %v", err)
	}
	// Distinct VisitorIPs with low-RPM key: per-key limit (3/min) MUST cap at 3.
	acceptedAcrossIPs := 0
	for i := 0; i < 8; i++ {
		_, _, err := eng.SubmitForm(ctx, "default", "pub-limited", core.SubmitFormInput{
			Data:      map[string]any{"n": 100 + i},
			ClientIP:  "198.51.100.90",
			VisitorIP: fmt.Sprintf("203.0.113.%d", i+1),
			APIKey:    lowRPMKey.APIKey,
		})
		if err == nil {
			acceptedAcrossIPs++
		}
	}
	if acceptedAcrossIPs != 3 {
		t.Fatalf("site key on public form bypassed per-key RPM limit: expected 3 accepted, got %d", acceptedAcrossIPs)
	}

	// 4. NUL byte in slug returns clean 404 (not 500 on Postgres).
	if _, _, err := eng.GetPublicForm(ctx, "default", "bad\x00slug", "198.51.100.1"); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("expected 404 for NUL slug on GetPublicForm, got %v", err)
	}
	if _, _, err := eng.SubmitForm(ctx, "default", "bad\x00slug", core.SubmitFormInput{Data: map[string]any{"a": "1"}}); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("expected 404 for NUL slug on SubmitForm, got %v", err)
	}
}
