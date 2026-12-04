package media

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultFetchTimeout   = 30 * time.Second
	defaultMaxRedirects   = 3
	defaultFetchUserAgent = "OvertCMS-MediaFetcher/1.0"
)

var (
	// ipv6GlobalUnicastPrefix restricts public IPv6 targets strictly to IANA Global Unicast (2000::/3).
	ipv6GlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")

	// nonPublicIPv4Prefixes lists reserved IPv4 ranges beyond Go's standard IsPrivate/IsLoopback/IsLinkLocal helpers.
	nonPublicIPv4Prefixes = func() []netip.Prefix {
		cidrs := []string{
			"0.0.0.0/8",       // "This" network (RFC 1122)
			"100.64.0.0/10",   // Shared Address Space / CGNAT (RFC 6598)
			"169.254.0.0/16",  // Link-local & cloud metadata (AWS/GCP/Azure)
			"192.0.0.0/24",    // IETF Protocol Assignments
			"192.0.2.0/24",    // TEST-NET-1
			"192.88.99.0/24",  // 6to4 Relay Anycast (deprecated RFC 7526)
			"198.18.0.0/15",   // Benchmarking
			"198.51.100.0/24", // TEST-NET-2
			"203.0.113.0/24",  // TEST-NET-3
			"240.0.0.0/4",     // Reserved / Broadcast
		}
		out := make([]netip.Prefix, 0, len(cidrs))
		for _, c := range cidrs {
			out = append(out, netip.MustParsePrefix(c))
		}
		return out
	}()

	// nonPublicGlobalIPv6Prefixes blocks non-routable/special allocations inside 2000::/3.
	nonPublicGlobalIPv6Prefixes = func() []netip.Prefix {
		cidrs := []string{
			"2001::/23",     // IETF Protocol Assignments (incl. Teredo 2001::/32, Benchmarking 2001:2::/48)
			"2001:db8::/32", // Documentation (RFC 3849)
			"2002::/16",     // 6to4
			"3fff::/20",     // Documentation (RFC 9637)
		}
		out := make([]netip.Prefix, 0, len(cidrs))
		for _, c := range cidrs {
			out = append(out, netip.MustParsePrefix(c))
		}
		return out
	}()
)

// IsPublicIP reports whether ip is a globally routable public unicast IP address.
// It explicitly unmaps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1), restricts IPv6
// strictly to Global Unicast (2000::/3 minus documentation/special prefixes), and blocks
// loopback, private, link-local/metadata, CGNAT, ULA, unspecified, multicast, and reserved ranges.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return isPublicAddr(addr)
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	// Unmap ::ffff:127.0.0.1 -> 127.0.0.1 so IPv4-mapped IPv6 cannot bypass IPv4 checks!
	addr = addr.Unmap()

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}

	if addr.Is6() {
		if !ipv6GlobalUnicastPrefix.Contains(addr) {
			return false
		}
		for _, pfx := range nonPublicGlobalIPv6Prefixes {
			if pfx.Contains(addr) {
				return false
			}
		}
		return true
	}

	for _, pfx := range nonPublicIPv4Prefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

// FetchedMedia holds the bounded response bytes and metadata returned by SafeFetcher.Fetch.
type FetchedMedia struct {
	Data        []byte
	ContentType string
	FinalURL    string
	Filename    string
}

// SafeFetcher downloads remote media URLs with strict SSRF protection, DNS-rebinding defense
// via validated-IP dialing, bounded redirect hops, and streaming byte caps.
type SafeFetcher struct {
	Timeout             time.Duration
	MaxRedirects        int
	AllowPrivateForTest bool // Strictly false in production; only toggleable in unit tests for positive download checks.
	UserAgent           string
	LookupIPAddr        func(ctx context.Context, host string) ([]net.IPAddr, error)
	Transport           http.RoundTripper // Optional override for deterministic unit tests (e.g. redirect mocks).

	mu               sync.Mutex
	defaultTransport *http.Transport
}

// NewSafeFetcher returns a production-hardened SafeFetcher with AllowPrivateForTest=false and MaxRedirects=3.
func NewSafeFetcher() *SafeFetcher {
	f := &SafeFetcher{
		Timeout:             defaultFetchTimeout,
		MaxRedirects:        defaultMaxRedirects,
		AllowPrivateForTest: false,
		UserAgent:           defaultFetchUserAgent,
	}
	f.defaultTransport = f.newDefaultTransport(defaultFetchTimeout)
	return f
}

func (f *SafeFetcher) newDefaultTransport(timeout time.Duration) *http.Transport {
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	return &http.Transport{
		Proxy:                 nil, // Never silently route through an unvalidated proxy.
		DialContext:           f.dialContext,
		DisableCompression:    true, // Prevent transparent gzip bomb amplification and preserve Content-Length.
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
}

func (f *SafeFetcher) sharedTransport(timeout time.Duration) http.RoundTripper {
	if f.Transport != nil {
		return f.Transport
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.defaultTransport == nil {
		f.defaultTransport = f.newDefaultTransport(timeout)
	}
	return f.defaultTransport
}

// CloseIdleConnections closes any idle connections on the fetcher's shared HTTP transport.
func (f *SafeFetcher) CloseIdleConnections() {
	if f == nil {
		return
	}
	f.mu.Lock()
	dt := f.defaultTransport
	f.mu.Unlock()
	if dt != nil {
		dt.CloseIdleConnections()
	}
	if t, ok := f.Transport.(*http.Transport); ok && t != nil {
		t.CloseIdleConnections()
	}
}

// Fetch downloads rawURL while enforcing SSRF rules, redirect limits, and a strict maxBytes cap.
func (f *SafeFetcher) Fetch(ctx context.Context, rawURL string, maxBytes int64) (*FetchedMedia, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("%w: maxBytes must be positive", ErrMediaTooLarge)
	}

	parsed, err := f.validateURL(rawURL)
	if err != nil {
		return nil, err
	}

	timeout := f.Timeout
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	maxRedirects := f.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}

	transport := f.sharedTransport(timeout)

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("%w: exceeded maximum %d redirects", ErrTooManyRedirects, maxRedirects)
			}
			if _, err := f.validateURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid request: %v", ErrSSRFBlocked, err)
	}
	ua := f.UserAgent
	if ua == "" {
		ua = defaultFetchUserAgent
	}
	req.Header.Set("User-Agent", ua)

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrTooManyRedirects) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: request failed", ErrMediaUnreachable)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.ContentLength <= maxBytes {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}
		return nil, fmt.Errorf("%w: remote server returned HTTP %d", ErrMediaUnreachable, resp.StatusCode)
	}

	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: remote Content-Length %d exceeds limit %d", ErrMediaTooLarge, resp.ContentLength, maxBytes)
	}

	// Strictly bound memory usage using io.LimitReader(resp.Body, maxBytes+1).
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: failed reading response stream", ErrMediaUnreachable)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: remote payload exceeds maximum size of %d bytes", ErrMediaTooLarge, maxBytes)
	}

	finalURL := parsed.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	filename := extractFilenameFromResponse(resp, finalURL)
	return &FetchedMedia{
		Data:        data,
		ContentType: resp.Header.Get("Content-Type"),
		FinalURL:    finalURL,
		Filename:    filename,
	}, nil
}

func (f *SafeFetcher) validateURL(rawURL string) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrSSRFBlocked)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL: %v", ErrSSRFBlocked, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: scheme %q is not allowed (only http and https)", ErrSSRFBlocked, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL userinfo credentials are not allowed", ErrSSRFBlocked)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: URL host is empty", ErrSSRFBlocked)
	}
	if !f.AllowPrivateForTest {
		if port := u.Port(); port != "" {
			if (scheme == "http" && port != "80") || (scheme == "https" && port != "443") {
				return nil, fmt.Errorf("%w: port %q is not allowed for scheme %q", ErrSSRFBlocked, port, scheme)
			}
		}
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%w: IPv6 zone identifiers are not allowed", ErrSSRFBlocked)
		}
		if !f.AllowPrivateForTest && !isPublicAddr(addr) {
			return nil, fmt.Errorf("%w: host resolved to a disallowed IP address", ErrSSRFBlocked)
		}
	} else if !f.AllowPrivateForTest {
		lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
			return nil, fmt.Errorf("%w: host %q is blocked", ErrSSRFBlocked, host)
		}
	}

	return u, nil
}

func (f *SafeFetcher) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid dial address %q", ErrSSRFBlocked, addr)
	}
	if !f.AllowPrivateForTest && port != "80" && port != "443" {
		return nil, fmt.Errorf("%w: port %q is not allowed", ErrSSRFBlocked, port)
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	if parsedAddr, err := netip.ParseAddr(host); err == nil {
		if parsedAddr.Zone() != "" {
			return nil, fmt.Errorf("%w: IPv6 zone identifiers are not allowed", ErrSSRFBlocked)
		}
		if !f.AllowPrivateForTest && !isPublicAddr(parsedAddr) {
			return nil, fmt.Errorf("%w: host resolved to a disallowed IP address", ErrSSRFBlocked)
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.String(), port))
		if dialErr != nil {
			return nil, fmt.Errorf("%w: connection failed", ErrMediaUnreachable)
		}
		return conn, nil
	}

	lookup := f.LookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}

	ips, err := lookup(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("%w: DNS lookup failed", ErrMediaUnreachable)
	}

	// Validate EVERY resolved IP before dialing ANY of them (defeats DNS rebinding & dual-stack split attacks).
	if !f.AllowPrivateForTest {
		for _, ipAddr := range ips {
			if ipAddr.Zone != "" || !IsPublicIP(ipAddr.IP) {
				return nil, fmt.Errorf("%w: host resolved to a disallowed IP address", ErrSSRFBlocked)
			}
		}
	}

	for _, ipAddr := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
	}
	return nil, fmt.Errorf("%w: connection failed", ErrMediaUnreachable)
}

func extractFilenameFromResponse(resp *http.Response, finalURL string) string {
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			if fn := strings.TrimSpace(params["filename"]); fn != "" {
				return sanitizeFilename(fn)
			}
		}
	}
	if u, err := url.Parse(finalURL); err == nil {
		base := path.Base(u.Path)
		if base != "" && base != "/" && base != "." {
			return sanitizeFilename(base)
		}
	}
	return "media"
}

func sanitizeFilename(name string) string {
	name = strings.ToValidUTF8(name, "")
	var clean strings.Builder
	clean.Grow(len(name))
	for _, r := range name {
		if r == 0 || r < 0x20 || r == 0x7F {
			continue
		}
		if r == '\\' {
			clean.WriteByte('/')
			continue
		}
		clean.WriteRune(r)
	}
	base := path.Base(clean.String())
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == "/" || base == ".." {
		return "media"
	}
	return TruncateUTF8Bytes(base, 255)
}

// TruncateUTF8Bytes truncates s to at most maxBytes bytes without splitting a multi-byte UTF-8 rune.
func TruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := 0
	for idx := range s {
		if idx > maxBytes {
			break
		}
		n = idx
	}
	if n == 0 && len(s) > 0 {
		// Handle case where first rune alone exceeds maxBytes or falls cleanly within it.
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			return s[:size]
		}
		return ""
	}
	// Check if including the rune starting at n still fits within maxBytes.
	_, size := utf8.DecodeRuneInString(s[n:])
	if n+size <= maxBytes {
		return s[:n+size]
	}
	return s[:n]
}
