package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
)

const (
	maxWebhookPayloadTemplateBytes = 32 * 1024
	defaultWebhookHTTPTimeout      = 15 * time.Second
	maxWebhookErrorSnippetBytes    = 512
	rawDataTokenSentinel           = "__OVERTCMS_RAW_DATA_OBJECT__"
	rawEnvelopeTokenSentinel       = "__OVERTCMS_RAW_ENVELOPE_OBJECT__"
)

var (
	webhookPlaceholderRe     = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)
	bareRawDataRe            = regexp.MustCompile(`(:\s*|[\[,]\s*)\{\{\s*data\s*\}\}(\s*[,}\]])`)
	bareRawEnvelopeRe        = regexp.MustCompile(`(:\s*|[\[,]\s*)\{\{\s*envelope\s*\}\}(\s*[,}\]])`)
	exactRawDataPlaceholder  = regexp.MustCompile(`^\{\{\s*data\s*\}\}$`)
	exactRawEnvPlaceholder   = regexp.MustCompile(`^\{\{\s*envelope\s*\}\}$`)
	webhookHTTPDrainLimit    = int64(4096)
)

// prepareTemplateJSON replaces unquoted {{data}} / {{envelope}} object placeholders
// (e.g. `"client_payload": {{data}}`) with quoted sentinel strings so the template
// can be parsed and validated with encoding/json cleanly.
func prepareTemplateJSON(tpl string) string {
	out := tpl
	for {
		next := bareRawDataRe.ReplaceAllString(out, `$1"`+rawDataTokenSentinel+`"$2`)
		next = bareRawEnvelopeRe.ReplaceAllString(next, `$1"`+rawEnvelopeTokenSentinel+`"$2`)
		if next == out {
			break
		}
		out = next
	}
	return out
}

// ValidateWebhookPayloadTemplate validates an optional custom JSON payload template.
// Empty/whitespace-only templates mean "use the default OvertCMS envelope".
func ValidateWebhookPayloadTemplate(raw string) (string, *domain.ValidationIssue) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxWebhookPayloadTemplateBytes {
		return "", &domain.ValidationIssue{
			Field:      "payloadTemplate",
			Label:      "Payload Template",
			Code:       "max_length",
			Message:    fmt.Sprintf("payloadTemplate must be at most %d bytes", maxWebhookPayloadTemplateBytes),
			Constraint: map[string]any{"maxBytes": maxWebhookPayloadTemplateBytes},
		}
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", &domain.ValidationIssue{
			Field:   "payloadTemplate",
			Label:   "Payload Template",
			Code:    "invalid_payload_template",
			Message: "payloadTemplate must not contain NUL characters",
		}
	}

	prepared := prepareTemplateJSON(trimmed)
	var parsed any
	dec := json.NewDecoder(strings.NewReader(prepared))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return "", &domain.ValidationIssue{
			Field:   "payloadTemplate",
			Label:   "Payload Template",
			Code:    "invalid_payload_template",
			Message: fmt.Sprintf("payloadTemplate must be valid JSON (object or array): %v", err),
		}
	}
	// Reject trailing garbage after the root JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", &domain.ValidationIssue{
			Field:   "payloadTemplate",
			Label:   "Payload Template",
			Code:    "invalid_payload_template",
			Message: "payloadTemplate must contain a single JSON object or array",
		}
	}
	switch parsed.(type) {
	case map[string]any, []any:
		return trimmed, nil
	default:
		return "", &domain.ValidationIssue{
			Field:   "payloadTemplate",
			Label:   "Payload Template",
			Code:    "invalid_payload_template",
			Message: "payloadTemplate root must be a JSON object ({...}) or array ([...])",
		}
	}
}

// RenderWebhookPayload renders an optional custom JSON payload template against the
// canonical OvertCMS outbox envelope. When template is empty, rawEnvelope is returned unchanged.
// Rendering operates over the parsed JSON AST so interpolated values are always JSON-escaped.
func RenderWebhookPayload(template string, rawEnvelope json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(template)
	if trimmed == "" {
		if len(rawEnvelope) == 0 {
			return json.RawMessage("{}")
		}
		return rawEnvelope
	}

	var envMap map[string]any
	if len(rawEnvelope) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rawEnvelope))
		dec.UseNumber()
		_ = dec.Decode(&envMap)
	}
	if envMap == nil {
		envMap = map[string]any{}
	}

	prepared := prepareTemplateJSON(trimmed)
	var ast any
	dec := json.NewDecoder(strings.NewReader(prepared))
	dec.UseNumber()
	if err := dec.Decode(&ast); err != nil {
		// Defensive fallback if an unvalidated template somehow existed.
		if len(rawEnvelope) == 0 {
			return json.RawMessage("{}")
		}
		return rawEnvelope
	}

	rendered := interpolateWebhookAST(ast, envMap)
	out, err := json.Marshal(rendered)
	if err != nil {
		if len(rawEnvelope) == 0 {
			return json.RawMessage("{}")
		}
		return rawEnvelope
	}
	return json.RawMessage(out)
}

func interpolateWebhookAST(node any, env map[string]any) any {
	switch v := node.(type) {
	case map[string]any:
		res := make(map[string]any, len(v))
		for k, child := range v {
			res[k] = interpolateWebhookAST(child, env)
		}
		return res
	case []any:
		res := make([]any, len(v))
		for i, child := range v {
			res[i] = interpolateWebhookAST(child, env)
		}
		return res
	case string:
		if v == rawDataTokenSentinel || exactRawDataPlaceholder.MatchString(strings.TrimSpace(v)) {
			if dataObj, ok := env["data"]; ok && dataObj != nil {
				return dataObj
			}
			return map[string]any{}
		}
		if v == rawEnvelopeTokenSentinel || exactRawEnvPlaceholder.MatchString(strings.TrimSpace(v)) {
			return env
		}
		if !strings.Contains(v, "{{") {
			return v
		}
		return webhookPlaceholderRe.ReplaceAllStringFunc(v, func(match string) string {
			sub := webhookPlaceholderRe.FindStringSubmatch(match)
			if len(sub) < 2 {
				return ""
			}
			return lookupWebhookTemplatePath(env, sub[1])
		})
	default:
		return node
	}
}

func lookupWebhookTemplatePath(env map[string]any, path string) string {
	parts := strings.Split(path, ".")
	var cur any = env
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		next, exists := m[p]
		if !exists || next == nil {
			return ""
		}
		cur = next
	}
	switch val := cur.(type) {
	case string:
		return val
	case json.Number:
		return val.String()
	case bool:
		return strconv.FormatBool(val)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	default:
		raw, err := json.Marshal(val)
		if err != nil {
			return ""
		}
		return string(raw)
	}
}

// IsRawOvertCMSEnvelope reports whether payload appears to be an un-templated
// OvertCMS outbox envelope, allowing replayed deliveries to re-render cleanly
// after a webhook's payloadTemplate is added or updated.
func IsRawOvertCMSEnvelope(payload json.RawMessage) bool {
	if len(payload) == 0 {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return false
	}
	_, hasEvent := m["event"]
	_, hasSiteID := m["siteId"]
	_, hasResType := m["resourceType"]
	_, hasData := m["data"]
	return hasEvent && hasSiteID && hasResType && hasData
}

// ComputeWebhookSignature computes the canonical "sha256=<hex>" HMAC-SHA-256 signature header
// over "<timestamp>.<payload>" so the timestamp is cryptographically bound against replay attacks.
func ComputeWebhookSignature(secret, timestamp string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// BuildWebhookHTTPClient constructs the SSRF-hardened HTTP client shared by both the
// background delivery worker and synchronous admin webhook tests.
func BuildWebhookHTTPClient(allowPrivate bool, maxIdlePerHost int) *http.Client {
	if maxIdlePerHost <= 0 {
		maxIdlePerHost = 8
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("webhook ssrf blocked: invalid addr %q", addr)
		}
		if parsedAddr, err := netip.ParseAddr(host); err == nil {
			if parsedAddr.Zone() != "" || !media.IsPublicIP(parsedAddr.AsSlice()) {
				return nil, errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("webhook dns resolution failed for %q", host)
		}
		for _, ipAddr := range ips {
			if ipAddr.Zone != "" || !media.IsPublicIP(ipAddr.IP) {
				return nil, errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	return &http.Client{
		Timeout: defaultWebhookHTTPTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   maxIdlePerHost,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: defaultWebhookHTTPTimeout,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// DeliverWebhookHTTP performs a single SSRF-validated, HMAC-signed HTTP POST delivery
// and includes a sanitized snippet of non-2xx target response bodies in the error message.
func DeliverWebhookHTTP(
	ctx context.Context,
	client *http.Client,
	allowPrivate bool,
	d *domain.WebhookDelivery,
	secret string,
	customHeaders map[string]string,
	now time.Time,
) (int, error) {
	if err := validateWebhookURLSSRF(d.RequestURL, allowPrivate); err != nil {
		if strings.Contains(err.Error(), "not publicly routable") || strings.Contains(err.Error(), "localhost") {
			return 0, errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
		}
		return 0, fmt.Errorf("webhook ssrf blocked: %w", err)
	}
	if client == nil {
		client = BuildWebhookHTTPClient(allowPrivate, 4)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.RequestURL, bytes.NewReader(d.Payload))
	if err != nil {
		return 0, err
	}

	hasContentType := false
	hasUserAgent := false
	for k, v := range customHeaders {
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == "" || reservedWebhookHeaders[lower] || strings.HasPrefix(lower, "x-overtcms-") {
			continue
		}
		if lower == "content-type" {
			hasContentType = true
		}
		if lower == "user-agent" {
			hasUserAgent = true
		}
		req.Header.Set(k, v)
	}

	if !hasContentType {
		req.Header.Set("Content-Type", "application/json")
	}
	if !hasUserAgent {
		req.Header.Set("User-Agent", "OvertCMS-Webhook/1.0")
	}

	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	req.Header.Set("X-OvertCMS-Signature", ComputeWebhookSignature(secret, ts, d.Payload))
	req.Header.Set("X-OvertCMS-Event", d.EventType)
	req.Header.Set("X-OvertCMS-Delivery-ID", d.ID)
	req.Header.Set("X-OvertCMS-Timestamp", ts)

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookHTTPDrainLimit))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxWebhookErrorSnippetBytes))
		snippet := sanitizeWebhookErrorSnippet(string(snippetBytes))
		if snippet != "" {
			return resp.StatusCode, fmt.Errorf("webhook target returned HTTP %d: %s", resp.StatusCode, snippet)
		}
		return resp.StatusCode, fmt.Errorf("webhook target returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func sanitizeWebhookErrorSnippet(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	lastSpace := false
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r == ' ' || r == '\t' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxWebhookErrorSnippetBytes {
		out = out[:maxWebhookErrorSnippetBytes]
	}
	return out
}
