package schemasync

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const (
	httpClientTimeout    = 30 * time.Second
	maxHTTPResponseBytes = 16 << 20 // 16 MiB cap on remote API responses
)

// Target abstracts local Engine and remote HTTP Agent API schema synchronization backends.
type Target interface {
	GetSiteSchema(ctx context.Context) (*core.SiteSchemaContract, error)
	UpdateSite(ctx context.Context, input core.UpdateSiteInput) error
	CreateComponent(ctx context.Context, input core.CreateComponentInput) error
	UpdateComponent(ctx context.Context, slug string, input core.UpdateComponentInput) error
	DeleteComponent(ctx context.Context, slug string) error
	CreatePostType(ctx context.Context, input core.CreatePostTypeInput) error
	UpdatePostType(ctx context.Context, slug string, input core.UpdatePostTypeInput) error
	DeletePostType(ctx context.Context, slug string, confirmBreaking bool) error
}

// ApplyOptions configures declarative schema synchronization execution.
type ApplyOptions struct {
	DryRun              bool
	AllowBreaking       bool
	Prune               bool
	ExpectedFingerprint string
}

// ApplyResult summarizes a declarative schema apply (or dry-run) run.
type ApplyResult struct {
	DryRun             bool   `json:"dryRun"`
	Applied            int    `json:"applied"`
	InitialFingerprint string `json:"initialFingerprint"`
	FinalFingerprint   string `json:"finalFingerprint"`
	Plan               *Plan  `json:"plan"`
}

// Apply computes and executes the schema plan against target.
// If DryRun is true, zero mutations are executed.
// If any planned operation is breaking and AllowBreaking is false, Apply fails fast with zero mutations.
func Apply(ctx context.Context, target Target, desired SchemaFile, opts ApplyOptions) (*ApplyResult, error) {
	current, err := target.GetSiteSchema(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch current site schema: %w", err)
	}
	if opts.ExpectedFingerprint != "" && current.SchemaFingerprint != opts.ExpectedFingerprint {
		return nil, fmt.Errorf("schema fingerprint mismatch: expected %q, target has %q", opts.ExpectedFingerprint, current.SchemaFingerprint)
	}

	plan, err := ComputePlan(*current, desired, PlanOptions{Prune: opts.Prune})
	if err != nil {
		return nil, err
	}

	res := &ApplyResult{
		DryRun:             opts.DryRun,
		InitialFingerprint: current.SchemaFingerprint,
		FinalFingerprint:   current.SchemaFingerprint,
		Plan:               plan,
	}
	if !plan.HasChanges || opts.DryRun {
		return res, nil
	}
	if ht, ok := target.(*HTTPTarget); ok && !ht.exactModeConfirmed {
		return res, errors.New("remote server or proxy did not confirm exact schema fingerprint enforcement (missing X-Schema-Fingerprint-Mode: exact on GET /agent/v1/schema preflight); refusing to send mutating writes")
	}
	if plan.HasBreaking && !opts.AllowBreaking {
		var breakingOps []string
		for _, op := range plan.Operations {
			if op.Breaking {
				breakingOps = append(breakingOps, fmt.Sprintf("%s %s", op.Kind, sanitizeTerminalText(op.Slug)))
			}
		}
		return res, fmt.Errorf("refusing to apply %d breaking schema operation(s) without --allow-breaking: %s", len(breakingOps), strings.Join(breakingOps, ", "))
	}

	runNonce, err := newSyncRunNonce()
	if err != nil {
		return res, fmt.Errorf("generate apply nonce: %w", err)
	}
	runningFP := current.SchemaFingerprint

	for i, op := range plan.Operations {
		var stepResultFP string
		stepCtx := withSyncStepContext(ctx, syncStepContext{
			runNonce:            runNonce,
			expectedFingerprint: runningFP,
			stepIndex:           i,
			resultFingerprint:   &stepResultFP,
		})
		if err := executeOperation(stepCtx, target, op, opts.AllowBreaking); err != nil {
			if errors.Is(err, errPostCommitProtocol) {
				res.Applied++
			}
			return res, fmt.Errorf("apply %s %q: %w", op.Kind, op.Slug, err)
		}
		res.Applied++
		if stepResultFP != "" {
			// Chain the next expected fingerprint directly from the write's committed result
			// rather than performing a separate GET that could absorb concurrent edits.
			runningFP = stepResultFP
			res.FinalFingerprint = runningFP
		} else {
			afterStep, fpErr := target.GetSiteSchema(ctx)
			if fpErr != nil {
				return res, fmt.Errorf("refresh schema fingerprint after %s %q: %w", op.Kind, op.Slug, fpErr)
			}
			if afterStep != nil {
				runningFP = afterStep.SchemaFingerprint
				res.FinalFingerprint = runningFP
			}
		}
	}
	return res, nil
}

func newSyncRunNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func executeOperation(ctx context.Context, target Target, op Operation, allowBreaking bool) error {
	switch op.Kind {
	case OpUpdateSite:
		if op.site == nil {
			return nil
		}
		in := buildSiteUpdateInput(*op.site)
		return target.UpdateSite(ctx, in)

	case OpCreateComponent:
		cs := op.component
		return target.CreateComponent(ctx, core.CreateComponentInput{
			Slug:        strings.TrimSpace(cs.Slug),
			Label:       strings.TrimSpace(cs.Label),
			Instruction: cs.Instruction,
			AIWritable:  cloneBoolPtr(cs.AIWritable),
			Fields:      cloneFields(cs.Fields),
		})

	case OpUpdateComponent:
		cs := op.component
		label := strings.TrimSpace(cs.Label)
		instr := cs.Instruction
		fields := cloneFields(cs.Fields)
		aiWritable := schema.BoolPtr(true)
		if cs.AIWritable != nil {
			aiWritable = cloneBoolPtr(cs.AIWritable)
		}
		return target.UpdateComponent(ctx, op.Slug, core.UpdateComponentInput{
			Label:                 &label,
			Instruction:           &instr,
			AIWritable:            aiWritable,
			Fields:                &fields,
			ConfirmBreakingChange: allowBreaking && op.Breaking,
		})

	case OpDeleteComponent:
		return target.DeleteComponent(ctx, op.Slug)

	case OpCreatePostType:
		pts := op.postType
		var caps *schema.PostTypeCapabilities
		if pts.Capabilities != nil {
			c := *pts.Capabilities
			caps = &c
		}
		return target.CreatePostType(ctx, core.CreatePostTypeInput{
			Slug:            strings.TrimSpace(pts.Slug),
			SingularName:    strings.TrimSpace(pts.SingularName),
			PluralName:      strings.TrimSpace(pts.PluralName),
			Kind:            strings.TrimSpace(pts.Kind),
			Instruction:     pts.Instruction,
			Capabilities:    caps,
			URLTemplate:     strings.TrimSpace(pts.URLTemplate),
			DisplayField:    strings.TrimSpace(pts.DisplayField),
			SlugSourceField: strings.TrimSpace(pts.SlugSourceField),
			Fields:          cloneFields(pts.Fields),
		})

	case OpUpdatePostType:
		pts := op.postType
		singular := strings.TrimSpace(pts.SingularName)
		plural := strings.TrimSpace(pts.PluralName)
		kind := strings.TrimSpace(pts.Kind)
		if kind == "" {
			kind = schema.PostTypeKindCollection
		}
		instr := pts.Instruction
		urlTpl := strings.TrimSpace(pts.URLTemplate)
		dispField := strings.TrimSpace(pts.DisplayField)
		slugSrc := strings.TrimSpace(pts.SlugSourceField)
		fields := cloneFields(pts.Fields)
		caps := schema.DefaultCapabilities()
		if pts.Capabilities != nil {
			caps = *pts.Capabilities
		}
		return target.UpdatePostType(ctx, op.Slug, core.UpdatePostTypeInput{
			SingularName:          &singular,
			PluralName:            &plural,
			Kind:                  &kind,
			Instruction:           &instr,
			Capabilities:          &caps,
			URLTemplate:           &urlTpl,
			DisplayField:          &dispField,
			SlugSourceField:       &slugSrc,
			Fields:                &fields,
			ConfirmBreakingChange: allowBreaking && op.Breaking,
		})

	case OpDeletePostType:
		return target.DeletePostType(ctx, op.Slug, allowBreaking)

	default:
		return fmt.Errorf("unsupported schema operation kind %q", op.Kind)
	}
}

func buildSiteUpdateInput(spec SiteSpec) core.UpdateSiteInput {
	var in core.UpdateSiteInput
	if s := strings.TrimSpace(spec.Name); s != "" {
		in.Name = &s
	}
	if spec.BaseURL.Set {
		if spec.BaseURL.Null || strings.TrimSpace(spec.BaseURL.Value) == "" {
			in.ClearFields = append(in.ClearFields, "baseUrl")
		} else {
			baseURL := strings.TrimSpace(spec.BaseURL.Value)
			in.BaseURL = &baseURL
		}
	}
	if s := strings.TrimSpace(spec.Timezone); s != "" {
		in.Timezone = &s
	}
	if s := strings.TrimSpace(spec.DefaultLocale); s != "" {
		in.DefaultLocale = &s
	}
	if len(spec.Locales) > 0 {
		locs := normalizeLocales(spec.Locales)
		in.Locales = &locs
	}
	if spec.Instruction.Set {
		if spec.Instruction.Null || spec.Instruction.Value == "" {
			in.ClearFields = append(in.ClearFields, "instruction")
		} else {
			instr := spec.Instruction.Value
			in.Instruction = &instr
		}
	}
	return in
}

type syncStepCtxKey struct{}

type syncStepContext struct {
	runNonce            string
	expectedFingerprint string
	stepIndex           int
	resultFingerprint   *string
}

func withSyncStepContext(ctx context.Context, sc syncStepContext) context.Context {
	return context.WithValue(ctx, syncStepCtxKey{}, sc)
}

func syncStepFromContext(ctx context.Context) (syncStepContext, bool) {
	sc, ok := ctx.Value(syncStepCtxKey{}).(syncStepContext)
	return sc, ok
}

// --- Direct Core Engine Target ---

// EngineTarget executes schema synchronization directly against an in-process *core.Engine.
type EngineTarget struct {
	Engine   *core.Engine
	SiteSlug string
	Actor    domain.Actor
}

func (t *EngineTarget) actorCtx(ctx context.Context) context.Context {
	actor := t.Actor
	if actor.Kind == "" {
		actor = domain.Actor{Kind: domain.ActorKindSystem, ID: "cli-schema-sync", Name: "overtcms schema"}
	}
	outCtx := core.WithActor(ctx, actor)
	if sc, ok := syncStepFromContext(ctx); ok {
		if sc.expectedFingerprint != "" {
			outCtx = core.WithExactSchemaFingerprint(outCtx, sc.expectedFingerprint)
		}
		if sc.resultFingerprint != nil {
			outCtx = core.WithSchemaFingerprintOut(outCtx, sc.resultFingerprint)
		}
	}
	return outCtx
}

func (t *EngineTarget) GetSiteSchema(ctx context.Context) (*core.SiteSchemaContract, error) {
	return t.Engine.GetSiteSchema(ctx, t.SiteSlug)
}

func (t *EngineTarget) UpdateSite(ctx context.Context, input core.UpdateSiteInput) error {
	_, err := t.Engine.UpdateSite(t.actorCtx(ctx), t.SiteSlug, input)
	return err
}

func (t *EngineTarget) CreateComponent(ctx context.Context, input core.CreateComponentInput) error {
	_, err := t.Engine.CreateComponent(t.actorCtx(ctx), t.SiteSlug, input)
	return err
}

func (t *EngineTarget) UpdateComponent(ctx context.Context, slug string, input core.UpdateComponentInput) error {
	_, err := t.Engine.UpdateComponent(t.actorCtx(ctx), t.SiteSlug, slug, input)
	return err
}

func (t *EngineTarget) DeleteComponent(ctx context.Context, slug string) error {
	return t.Engine.DeleteComponent(t.actorCtx(ctx), t.SiteSlug, slug)
}

func (t *EngineTarget) CreatePostType(ctx context.Context, input core.CreatePostTypeInput) error {
	_, err := t.Engine.CreatePostType(t.actorCtx(ctx), t.SiteSlug, input)
	return err
}

func (t *EngineTarget) UpdatePostType(ctx context.Context, slug string, input core.UpdatePostTypeInput) error {
	_, _, err := t.Engine.UpdatePostType(t.actorCtx(ctx), t.SiteSlug, slug, input)
	return err
}

func (t *EngineTarget) DeletePostType(ctx context.Context, slug string, confirmBreaking bool) error {
	return t.Engine.DeletePostType(t.actorCtx(ctx), t.SiteSlug, slug, confirmBreaking)
}

// --- Remote HTTP Agent API Target ---

var errPostCommitProtocol = errors.New("server committed write but response violated exact-mode protocol")

// HTTPTarget executes schema synchronization against a running OvertCMS Agent Plane.
type HTTPTarget struct {
	baseURL            string
	safeBaseURL        string
	apiKey             string
	siteSlug           string
	client             *http.Client
	exactModeConfirmed bool
}

// NewHTTPTarget validates rawBaseURL and returns a hardened HTTPTarget.
// Cross-origin redirects are refused so Bearer credentials cannot leak.
func NewHTTPTarget(rawBaseURL, apiKey, siteSlug string) (*HTTPTarget, error) {
	trimmed := strings.TrimSpace(rawBaseURL)
	if trimmed == "" {
		return nil, errors.New("base url must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid url syntax")
	}
	scheme := strings.ToLower(u.Scheme)
	safeCopy := *u
	safeCopy.User = nil
	safeCopy.RawQuery = ""
	safeCopy.Fragment = ""
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url %q must be an absolute http:// or https:// URL", sanitizeTerminalText(safeCopy.String()))
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	safeCopy.Path = u.Path

	client := &http.Client{
		Timeout: httpClientTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			prev := via[len(via)-1].URL
			if !strings.EqualFold(prev.Scheme, req.URL.Scheme) || !strings.EqualFold(prev.Host, req.URL.Host) {
				return fmt.Errorf("refusing cross-origin redirect from %s://%s to %s://%s",
					sanitizeTerminalText(prev.Scheme), sanitizeTerminalText(prev.Host),
					sanitizeTerminalText(req.URL.Scheme), sanitizeTerminalText(req.URL.Host))
			}
			return nil
		},
	}

	return &HTTPTarget{
		baseURL:     u.String(),
		safeBaseURL: sanitizeTerminalText(safeCopy.String()),
		apiKey:      strings.TrimSpace(apiKey),
		siteSlug:    strings.TrimSpace(siteSlug),
		client:      client,
	}, nil
}

func (h *HTTPTarget) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var bodyReader io.Reader
	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(rawBody)
	}

	endpoint := h.baseURL + path
	safeEndpoint := h.safeBaseURL + path
	sc, hasStep := syncStepFromContext(ctx)
	if method != http.MethodGet && method != http.MethodHead && hasStep && sc.expectedFingerprint != "" {
		// Propagate exact mode via BOTH header AND query parameter so a reverse proxy that
		// strips custom If-Schema-Fingerprint-Mode headers on writes still cannot downgrade
		// the server out of atomic exact-mode enforcement.
		sep := "?"
		if strings.Contains(endpoint, "?") {
			sep = "&"
		}
		endpoint += sep + "schemaFingerprintMode=exact"
		safeEndpoint += sep + "schemaFingerprintMode=exact"
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build request for %s: %w", safeEndpoint, err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if h.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+h.apiKey)
	}
	if h.siteSlug != "" {
		req.Header.Set("X-OvertCMS-Site", h.siteSlug)
	}
	if method == http.MethodGet && path == "/agent/v1/schema" {
		req.Header.Set("If-Schema-Fingerprint-Mode", "exact")
	}
	if method != http.MethodGet && method != http.MethodHead {
		hBuf := bytes.NewBuffer(nil)
		if hasStep {
			fmt.Fprintf(hBuf, "%s#%d\n", sc.runNonce, sc.stepIndex)
			if sc.expectedFingerprint != "" {
				req.Header.Set("If-Schema-Fingerprint", sc.expectedFingerprint)
				req.Header.Set("If-Schema-Fingerprint-Mode", "exact")
			}
		} else if nonce, nErr := newSyncRunNonce(); nErr == nil {
			hBuf.WriteString(nonce + "\n")
		}
		hBuf.WriteString(method + " " + path + "\n")
		hBuf.Write(rawBody)
		sum := sha256.Sum256(hBuf.Bytes())
		req.Header.Set("Idempotency-Key", "schema-sync-"+hex.EncodeToString(sum[:16]))
	}

	resp, err := h.client.Do(req)
	if err != nil {
		var uErr *url.Error
		if errors.As(err, &uErr) {
			uErr.URL = safeEndpoint
		}
		return fmt.Errorf("%s %s: %w", method, safeEndpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read response from %s %s: %w", method, safeEndpoint, err)
	}
	if int64(len(respBytes)) > maxHTTPResponseBytes {
		return fmt.Errorf("response from %s %s exceeds %d byte limit", method, safeEndpoint, maxHTTPResponseBytes)
	}
	// Reject cross-run replays when no fresh per-run nonce is bound; with a fresh cryptographic
	// runNonce, a 2xx Idempotency-Replayed header indicates a transport retry of THIS step.
	if method != http.MethodGet && method != http.MethodHead && (!hasStep || sc.runNonce == "") && strings.EqualFold(resp.Header.Get("Idempotency-Replayed"), "true") {
		return fmt.Errorf("%s %s returned a replayed idempotency receipt instead of executing a fresh mutation", method, safeEndpoint)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned HTTP %d: %s", method, safeEndpoint, resp.StatusCode, sanitizeTerminalText(string(respBytes)))
	}
	if method == http.MethodGet && path == "/agent/v1/schema" {
		h.exactModeConfirmed = strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Schema-Fingerprint-Mode")), "exact")
	}
	if hasStep && method != http.MethodGet && method != http.MethodHead && sc.expectedFingerprint != "" {
		// Fail closed if an older server or intermediate proxy stripped exact-mode enforcement
		// or failed to return the committed X-Schema-Fingerprint (never silently fall back to
		// a racy GET that could absorb concurrent schema edits).
		if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Schema-Fingerprint-Mode")), "exact") {
			return fmt.Errorf("%w: %s %s did not confirm exact schema fingerprint enforcement (missing X-Schema-Fingerprint-Mode: exact)", errPostCommitProtocol, method, safeEndpoint)
		}
		fp := strings.TrimSpace(resp.Header.Get("X-Schema-Fingerprint"))
		if fp == "" {
			return fmt.Errorf("%w: %s %s did not return committed X-Schema-Fingerprint header", errPostCommitProtocol, method, safeEndpoint)
		}
		if sc.resultFingerprint != nil {
			*sc.resultFingerprint = fp
		}
	} else if hasStep && sc.resultFingerprint != nil {
		if fp := strings.TrimSpace(resp.Header.Get("X-Schema-Fingerprint")); fp != "" {
			*sc.resultFingerprint = fp
		}
	}
	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response from %s %s: %w", method, safeEndpoint, err)
		}
	}
	return nil
}

func (h *HTTPTarget) GetSiteSchema(ctx context.Context) (*core.SiteSchemaContract, error) {
	var contract core.SiteSchemaContract
	if err := h.doJSON(ctx, http.MethodGet, "/agent/v1/schema", nil, &contract); err != nil {
		return nil, err
	}
	return &contract, nil
}

func (h *HTTPTarget) UpdateSite(ctx context.Context, input core.UpdateSiteInput) error {
	return h.doJSON(ctx, http.MethodPatch, "/agent/v1/site", map[string]any{
		"name":          input.Name,
		"baseUrl":       input.BaseURL,
		"timezone":      input.Timezone,
		"defaultLocale": input.DefaultLocale,
		"locales":       input.Locales,
		"instruction":   input.Instruction,
		"clearFields":   input.ClearFields,
	}, nil)
}

func (h *HTTPTarget) CreateComponent(ctx context.Context, input core.CreateComponentInput) error {
	return h.doJSON(ctx, http.MethodPost, "/agent/v1/schema/components", input, nil)
}

func (h *HTTPTarget) UpdateComponent(ctx context.Context, slug string, input core.UpdateComponentInput) error {
	return h.doJSON(ctx, http.MethodPatch, "/agent/v1/schema/components/"+url.PathEscape(slug), input, nil)
}

func (h *HTTPTarget) DeleteComponent(ctx context.Context, slug string) error {
	return h.doJSON(ctx, http.MethodDelete, "/agent/v1/schema/components/"+url.PathEscape(slug), nil, nil)
}

func (h *HTTPTarget) CreatePostType(ctx context.Context, input core.CreatePostTypeInput) error {
	return h.doJSON(ctx, http.MethodPost, "/agent/v1/schema/post-types", input, nil)
}

func (h *HTTPTarget) UpdatePostType(ctx context.Context, slug string, input core.UpdatePostTypeInput) error {
	return h.doJSON(ctx, http.MethodPatch, "/agent/v1/schema/post-types/"+url.PathEscape(slug), input, nil)
}

func (h *HTTPTarget) DeletePostType(ctx context.Context, slug string, confirmBreaking bool) error {
	p := "/agent/v1/schema/post-types/" + url.PathEscape(slug)
	if confirmBreaking {
		p += "?confirmBreakingChange=true"
	}
	return h.doJSON(ctx, http.MethodDelete, p, nil, nil)
}

// sanitizeTerminalText strips ANSI/VT escape sequences and C0/C1/Cf control characters
// from untrusted remote HTTP error bodies before surfacing them in CLI errors.
func sanitizeTerminalText(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	const maxLen = 1024
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	n := len(s)
	i := 0
	for i < n && b.Len() < maxLen {
		if s[i] == 0x1b {
			i++
			if i >= n {
				break
			}
			switch s[i] {
			case '[':
				i++
				for i < n && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < n {
					i++
				}
			case ']':
				i++
				for i < n {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < n && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			default:
				i++
			}
			continue
		}
		if s[i] == 0x9b {
			i++
			for i < n && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == 0x9b {
			for i < n && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if i < n {
		out += "..."
	}
	return out
}
