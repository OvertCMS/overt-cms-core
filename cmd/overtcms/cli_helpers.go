package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

func initCLIEngine(st store.Store, cfg config.Config, logger *slog.Logger) (*core.Engine, func(), error) {
	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return nil, nil, fmt.Errorf("init engine: %w", err)
	}
	return engine, func() { _ = engine.Close() }, nil
}

const (
	cliHTTPTimeout      = 30 * time.Second
	cliMaxResponseBytes = 16 << 20 // 16 MiB cap on remote schema/API responses
)

// newCLIHTTPClient returns an HTTP client hardened for operator CLI requests:
// explicit timeout and strict same-origin redirect enforcement so Bearer API keys
// are never forwarded to a different host or downgraded from HTTPS to HTTP.
func newCLIHTTPClient() *http.Client {
	return &http.Client{
		Timeout: cliHTTPTimeout,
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
}

func nextFlagValue(args []string, flag string, idx *int, allowDash bool) (string, error) {
	if *idx+1 >= len(args) {
		return "", fmt.Errorf("flag %s requires a value", flag)
	}
	raw := args[*idx+1]
	v := strings.TrimSpace(raw)
	if v == "" || (strings.HasPrefix(v, "-") && (!allowDash || v != "-")) {
		return "", fmt.Errorf("flag %s requires a value", flag)
	}
	*idx++
	return v, nil
}

// hasVisiblePasswordChar returns true iff s contains at least one visible non-control,
// non-format, non-whitespace rune (rejecting empty, space-only, ZWSP U+200B, Hangul Filler
// U+3164, NBSP, and C0/C1 control-only passwords).
func hasVisiblePasswordChar(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u3164' || r == '\u115f' || r == '\u1160' || r == '\uffa0' {
			continue
		}
		return true
	}
	return false
}

// nextSecretFlagValue parses a space-separated secret flag value (e.g. --password, --api-key)
// without trimming leading/trailing whitespace and without echoing the secret value in errors.
func nextSecretFlagValue(args []string, flag string, idx *int) (string, error) {
	if *idx+1 >= len(args) {
		return "", fmt.Errorf("flag %s requires a value", flag)
	}
	raw := args[*idx+1]
	trimmed := strings.TrimSpace(raw)
	if !hasVisiblePasswordChar(raw) || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("flag %s requires a value (use %s=<value> for values starting with '-')", flag, flag)
	}
	*idx++
	return raw, nil
}

func equalFlagValue(arg string) (string, error) {
	parts := strings.SplitN(arg, "=", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
		return "", fmt.Errorf("flag %s requires a non-empty value", parts[0])
	}
	return strings.TrimSpace(parts[1]), nil
}

// sanitizeTerminalText strips ANSI/VT escape sequences and C0/C1/Cf control characters
// from untrusted remote HTTP error bodies before printing them to a terminal.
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

func parseBoolFlag(arg string) (name string, val bool, matched bool, err error) {
	if strings.HasPrefix(arg, "--") {
		rest := arg[2:]
		if idx := strings.IndexByte(rest, '='); idx >= 0 {
			b, pErr := strconv.ParseBool(strings.TrimSpace(rest[idx+1:]))
			if pErr != nil {
				return rest[:idx], false, true, fmt.Errorf("invalid boolean value for flag --%s: %q", rest[:idx], rest[idx+1:])
			}
			return rest[:idx], b, true, nil
		}
		return rest, true, true, nil
	}
	if strings.HasPrefix(arg, "-") && len(arg) > 1 {
		rest := arg[1:]
		if idx := strings.IndexByte(rest, '='); idx >= 0 {
			b, pErr := strconv.ParseBool(strings.TrimSpace(rest[idx+1:]))
			if pErr != nil {
				return rest[:idx], false, true, fmt.Errorf("invalid boolean value for flag -%s: %q", rest[:idx], rest[idx+1:])
			}
			return rest[:idx], b, true, nil
		}
		return rest, true, true, nil
	}
	return "", false, false, nil
}

func redactURLForError(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	cp.RawQuery = ""
	cp.Fragment = ""
	return sanitizeTerminalText(cp.String())
}

func validateBaseURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("url must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid url syntax")
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url %q must be an absolute http:// or https:// URL", redactURLForError(u))
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func fetchRemoteSiteSchema(ctx context.Context, rawBaseURL, apiKey, siteSlug string) (*core.SiteSchemaContract, error) {
	baseURL, err := validateBaseURL(rawBaseURL)
	if err != nil {
		return nil, err
	}
	endpoint := baseURL.String() + "/agent/v1/schema"
	safeEndpoint := redactURLForError(baseURL) + "/agent/v1/schema"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build schema request for %s: %w", safeEndpoint, err)
	}
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	if strings.TrimSpace(siteSlug) != "" {
		req.Header.Set("X-OvertCMS-Site", strings.TrimSpace(siteSlug))
	}

	resp, err := newCLIHTTPClient().Do(req)
	if err != nil {
		var uErr *url.Error
		if errors.As(err, &uErr) {
			uErr.URL = safeEndpoint
		}
		return nil, fmt.Errorf("fetch %s: %w", safeEndpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, cliMaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read schema response from %s: %w", safeEndpoint, err)
	}
	if int64(len(body)) > cliMaxResponseBytes {
		return nil, fmt.Errorf("schema response from %s exceeds %d byte limit", safeEndpoint, cliMaxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned HTTP %d: %s", safeEndpoint, resp.StatusCode, sanitizeTerminalText(string(body)))
	}

	var contract core.SiteSchemaContract
	if err := json.Unmarshal(body, &contract); err != nil {
		return nil, fmt.Errorf("decode schema JSON from %s: %w", safeEndpoint, err)
	}
	return &contract, nil
}

// writeFileAtomic writes data to outPath via a temporary file in the same directory
// followed by Sync, Close, and atomic os.Rename.
func writeFileAtomic(outPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create parent directory for %q: %w", outPath, err)
		}
	}
	f, err := os.CreateTemp(dir, ".overtcms-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", outPath, err)
	}
	tmpPath := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath) //nolint:gosec // operator-supplied CLI temp file cleanup
		}
	}()

	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file %q: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil { //nolint:gosec // operator-supplied CLI destination path
		return fmt.Errorf("rename temp file to %q: %w", outPath, err)
	}
	committed = true
	return nil
}
