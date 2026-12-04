package media

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	awsAlgorithm              = "AWS4-HMAC-SHA256"
	unsignedPayload           = "UNSIGNED-PAYLOAD"
	maxS3UnknownSizeSpoolSize = 513 << 20 // 513 MiB upper bound when spooling unknown-size PutStream
	defaultS3MetadataTimeout  = 30 * time.Second
)

func withDefaultS3Timeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func validateS3Bucket(bucket string, forcePathStyle bool) error {
	if bucket == "" {
		return errors.New("media: s3 bucket must not be empty")
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if c <= 0x20 || c >= 0x7F || strings.ContainsRune(`/\?#@:%`, rune(c)) {
			return fmt.Errorf("media: invalid s3 bucket name %q", bucket)
		}
	}
	if !forcePathStyle {
		if len(bucket) < 3 || len(bucket) > 63 {
			return fmt.Errorf("media: virtual-hosted s3 bucket %q must be 3-63 characters", bucket)
		}
		if strings.Contains(bucket, "..") || net.ParseIP(bucket) != nil {
			return fmt.Errorf("media: invalid virtual-hosted s3 bucket name %q", bucket)
		}
		for i := 0; i < len(bucket); i++ {
			c := bucket[i]
			isLowerAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if i == 0 || i == len(bucket)-1 {
				if !isLowerAlphaNum {
					return fmt.Errorf("media: invalid virtual-hosted s3 bucket name %q", bucket)
				}
				continue
			}
			if !isLowerAlphaNum && c != '-' && c != '.' {
				return fmt.Errorf("media: invalid virtual-hosted s3 bucket name %q", bucket)
			}
		}
	}
	return nil
}

func sanitizeHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "\r\n\x00") {
		v = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(v)
	}
	return v
}

// S3Config configures pure-Go AWS SigV4 S3/R2-compatible object storage.
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	ForcePathStyle  bool
	HTTPClient      *http.Client
	Now             func() time.Time
}

// S3Storage implements StorageDriver using pure-Go AWS Signature Version 4 signing
// with zero external AWS SDK dependencies.
type S3Storage struct {
	cfg        S3Config
	baseURL    *url.URL
	httpClient *http.Client
	nowFn      func() time.Time
}

// NewS3Storage constructs a validated S3Storage driver.
func NewS3Storage(cfg S3Config) (*S3Storage, error) {
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	cfg.Region = strings.TrimSpace(cfg.Region)
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.SecretAccessKey = strings.TrimSpace(cfg.SecretAccessKey)

	if err := validateS3Bucket(cfg.Bucket, cfg.ForcePathStyle); err != nil {
		return nil, err
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("media: s3 credentials must not be empty")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}

	rawEndpoint := cfg.Endpoint
	if rawEndpoint == "" {
		rawEndpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", cfg.Region)
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("media: invalid s3 endpoint %q", rawEndpoint)
	}
	if !cfg.ForcePathStyle && net.ParseIP(parsed.Hostname()) != nil {
		return nil, fmt.Errorf("media: s3 endpoint %q is an IP literal; enable forcePathStyle", rawEndpoint)
	}

	var client *http.Client
	if cfg.HTTPClient == nil {
		var transport *http.Transport
		if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
			transport = base.Clone()
		} else {
			transport = &http.Transport{}
		}
		transport.MaxIdleConns = 64
		transport.MaxIdleConnsPerHost = 32
		transport.IdleConnTimeout = 90 * time.Second
		transport.TLSHandshakeTimeout = 10 * time.Second
		transport.ResponseHeaderTimeout = 30 * time.Second

		// Omit http.Client.Timeout so large streaming uploads and downloads are never severed
		// mid-body; header latency is bounded by Transport.ResponseHeaderTimeout and caller ctx.
		client = &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		cp := *cfg.HTTPClient
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		client = &cp
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &S3Storage{
		cfg:        cfg,
		baseURL:    parsed,
		httpClient: client,
		nowFn:      nowFn,
	}, nil
}

func (s *S3Storage) Driver() string {
	return "s3"
}

// CloseIdleConnections closes any idle connections on the S3 client's HTTP transport.
func (s *S3Storage) CloseIdleConnections() {
	if s == nil || s.httpClient == nil {
		return
	}
	s.httpClient.CloseIdleConnections()
}

func (s *S3Storage) objectURL(key string) (*url.URL, string, error) {
	if err := ValidateStorageKey(key); err != nil {
		return nil, "", err
	}

	u := *s.baseURL
	basePath := encodeBasePath(u.Path)

	var canonicalPath string
	if s.cfg.ForcePathStyle {
		canonicalPath = basePath + "/" + awsURIEncode(s.cfg.Bucket, false) + "/" + encodeObjectKeyPath(key)
	} else {
		u.Host = s.cfg.Bucket + "." + u.Host
		canonicalPath = basePath + "/" + encodeObjectKeyPath(key)
	}
	if !strings.HasPrefix(canonicalPath, "/") {
		canonicalPath = "/" + canonicalPath
	}

	u.RawPath = canonicalPath
	decoded, err := url.PathUnescape(canonicalPath)
	if err != nil {
		decoded = canonicalPath
	}
	u.Path = decoded
	return &u, canonicalPath, nil
}

func (s *S3Storage) Put(ctx context.Context, key string, data []byte, contentType string) error {
	sum := sha256.Sum256(data)
	payloadHash := hex.EncodeToString(sum[:])

	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	// Every storage key is an immutable content UUID (<siteId>/<assetId>.<ext>), so edge CDNs can cache aggressively.
	req.Header.Set("Cache-Control", "public, max-age=31536000, immutable")

	s.signRequest(req, canonicalURI, payloadHash)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("media: s3 put: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("media: s3 put returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *S3Storage) PutStream(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return err
	}

	var (
		body        = r
		contentLen  = size
		payloadHash = unsignedPayload
	)
	if size == 0 {
		body = bytes.NewReader(nil)
		payloadHash = sha256HexEmpty
	} else if size < 0 {
		// AWS S3 and Cloudflare R2 reject chunked unsigned PUTs without Content-Length (411/501).
		// Spool unknown-size streams into a temporary file to compute exact Content-Length & SHA-256.
		tmp, err := os.CreateTemp("", "overtcms-s3-spool-*")
		if err != nil {
			return fmt.Errorf("media: s3 spool temp file: %w", err)
		}
		tmpName := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}()

		hasher := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(&ctxReader{ctx: ctx, r: r}, maxS3UnknownSizeSpoolSize+1))
		if copyErr != nil {
			if errors.Is(copyErr, context.Canceled) || errors.Is(copyErr, context.DeadlineExceeded) {
				return copyErr
			}
			return fmt.Errorf("media: s3 spool read: %w", copyErr)
		}
		if written > maxS3UnknownSizeSpoolSize {
			return fmt.Errorf("%w: stream exceeds s3 spool limit of %d bytes", ErrMediaTooLarge, maxS3UnknownSizeSpoolSize)
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("media: s3 spool seek: %w", err)
		}
		contentLen = written
		if written == 0 {
			body = bytes.NewReader(nil)
			payloadHash = sha256HexEmpty
		} else {
			body = tmp
			payloadHash = hex.EncodeToString(hasher.Sum(nil))
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), body)
	if err != nil {
		return err
	}
	req.ContentLength = contentLen
	if ct := sanitizeHeaderValue(contentType); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("Cache-Control", "public, max-age=31536000, immutable")

	s.signRequest(req, canonicalURI, payloadHash)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("media: s3 put stream: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("media: s3 put stream returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *S3Storage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	s.signRequest(req, canonicalURI, sha256HexEmpty)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("media: s3 get: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("media: s3 get returned HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// GetRange fetches an object (or byte range when rangeHeader is non-empty) from S3,
// returning response metadata alongside the streaming body (or nil body on HTTP 416).
func (s *S3Storage) GetRange(ctx context.Context, key, rangeHeader string) (*RangeObject, error) {
	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if rng := sanitizeHeaderValue(rangeHeader); rng != "" {
		req.Header.Set("Range", rng)
	}
	s.signRequest(req, canonicalURI, sha256HexEmpty)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("media: s3 get range: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return &RangeObject{
			StatusCode:    http.StatusRequestedRangeNotSatisfiable,
			ContentRange:  resp.Header.Get("Content-Range"),
			ContentLength: 0,
			ContentType:   resp.Header.Get("Content-Type"),
			ETag:          resp.Header.Get("ETag"),
		}, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("media: s3 get range returned HTTP %d", resp.StatusCode)
	}

	contentLen := resp.ContentLength
	if contentLen < 0 {
		if raw := strings.TrimSpace(resp.Header.Get("Content-Length")); raw != "" {
			if n, pErr := strconv.ParseInt(raw, 10, 64); pErr == nil && n >= 0 {
				contentLen = n
			}
		}
	}
	return &RangeObject{
		Body:          resp.Body,
		StatusCode:    resp.StatusCode,
		ContentRange:  resp.Header.Get("Content-Range"),
		ContentLength: contentLen,
		ContentType:   resp.Header.Get("Content-Type"),
		ETag:          resp.Header.Get("ETag"),
	}, nil
}

func (s *S3Storage) ReadHead(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return []byte{}, nil
	}
	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBytes-1))
	s.signRequest(req, canonicalURI, sha256HexEmpty)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("media: s3 read head: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, ErrNotFound
	}
	// S3 returns 416 Range Not Satisfiable when requesting bytes=0-N on a 0-byte object.
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return []byte{}, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("media: s3 read head returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("media: s3 read head body: %w", err)
	}
	return data, nil
}

func (s *S3Storage) Stat(ctx context.Context, key string) (int64, error) {
	ctx, cancel := withDefaultS3Timeout(ctx, defaultS3MetadataTimeout)
	defer cancel()

	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return 0, err
	}
	s.signRequest(req, canonicalURI, sha256HexEmpty)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("media: s3 stat: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("media: s3 stat returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 {
		return resp.ContentLength, nil
	}
	if raw := strings.TrimSpace(resp.Header.Get("Content-Length")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err == nil && n >= 0 {
			return n, nil
		}
	}
	return 0, errors.New("media: s3 stat missing valid Content-Length header")
}

func (s *S3Storage) Delete(ctx context.Context, key string) error {
	ctx, cancel := withDefaultS3Timeout(ctx, defaultS3MetadataTimeout)
	defer cancel()

	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), nil)
	if err != nil {
		return err
	}
	s.signRequest(req, canonicalURI, sha256HexEmpty)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("media: s3 delete: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return fmt.Errorf("media: s3 delete returned HTTP %d", resp.StatusCode)
}

// CopyObject performs a server-side S3 CopyObject from srcKey to dstKey within the same bucket,
// always replacing metadata so untrusted client-supplied S3 headers are never copied.
func (s *S3Storage) CopyObject(ctx context.Context, srcKey, dstKey string) error {
	return s.CopyObjectWithMetadata(ctx, srcKey, dstKey, "application/octet-stream", "")
}

// CopyObjectWithMetadata performs a server-side S3 CopyObject with X-Amz-Metadata-Directive: REPLACE,
// explicitly setting verified Content-Type and optional Content-Disposition headers.
func (s *S3Storage) CopyObjectWithMetadata(ctx context.Context, srcKey, dstKey, contentType, contentDisposition string) error {
	ctx, cancel := withDefaultS3Timeout(ctx, defaultS3MetadataTimeout)
	defer cancel()

	if err := ValidateStorageKey(srcKey); err != nil {
		return err
	}
	u, canonicalURI, err := s.objectURL(dstKey)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), nil)
	if err != nil {
		return err
	}
	copySource := "/" + awsURIEncode(s.cfg.Bucket, false) + "/" + encodeObjectKeyPath(srcKey)
	req.Header.Set("X-Amz-Copy-Source", copySource)
	req.Header.Set("X-Amz-Metadata-Directive", "REPLACE")
	ct := sanitizeHeaderValue(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	req.Header.Set("Content-Type", ct)
	if cd := sanitizeHeaderValue(contentDisposition); cd != "" {
		req.Header.Set("Content-Disposition", cd)
	}
	s.signRequest(req, canonicalURI, sha256HexEmpty)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("media: s3 copy object: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("media: s3 copy object returned HTTP %d", resp.StatusCode)
	}

	// S3 CopyObject can return HTTP 200 OK with an XML <Error> body when a server-side copy fails mid-stream.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("media: s3 copy object read body: %w", err)
	}
	bodyStr := string(body)
	if strings.Contains(bodyStr, "<Error>") || strings.Contains(bodyStr, "<Error ") ||
		strings.Contains(bodyStr, "<Error\t") || strings.Contains(bodyStr, "<Error\n") ||
		strings.Contains(bodyStr, "<Error\r") {
		return fmt.Errorf("media: s3 copy object failed with XML error in HTTP %d response", resp.StatusCode)
	}
	if !strings.Contains(bodyStr, "<CopyObjectResult") {
		return fmt.Errorf("media: s3 copy object missing CopyObjectResult in HTTP %d response", resp.StatusCode)
	}
	return nil
}

func (s *S3Storage) PresignPut(_ context.Context, key string, contentType string, size int64, ttl time.Duration) (*PresignedUpload, error) {
	if size < 0 {
		return nil, errors.New("media: presign put size must not be negative")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	// AWS SigV4 max presign duration is 7 days (604800 seconds).
	expiresSec := int64(ttl.Seconds())
	if expiresSec < 1 {
		expiresSec = 1
	}
	if expiresSec > 604800 {
		expiresSec = 604800
	}

	u, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return nil, err
	}

	now := s.nowFn().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.cfg.Region)

	headers := map[string]string{}
	headerMap := map[string]string{
		"host": canonicalHost(u, ""),
	}
	if contentType != "" {
		ct := strings.TrimSpace(contentType)
		headers["Content-Type"] = ct
		headerMap["content-type"] = ct
	}
	if size > 0 {
		sizeStr := strconv.FormatInt(size, 10)
		headers["Content-Length"] = sizeStr
		headerMap["content-length"] = sizeStr
	}

	signedHeaderNames := make([]string, 0, len(headerMap))
	for k := range headerMap {
		signedHeaderNames = append(signedHeaderNames, k)
	}
	sort.Strings(signedHeaderNames)

	var canonHeadersBuf strings.Builder
	for _, k := range signedHeaderNames {
		canonHeadersBuf.WriteString(k)
		canonHeadersBuf.WriteByte(':')
		canonHeadersBuf.WriteString(headerMap[k])
		canonHeadersBuf.WriteByte('\n')
	}
	canonicalHeaders := canonHeadersBuf.String()
	signedHeaders := strings.Join(signedHeaderNames, ";")

	queryPairs := [][2]string{
		{"X-Amz-Algorithm", awsAlgorithm},
		{"X-Amz-Credential", s.cfg.AccessKeyID + "/" + credentialScope},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", strconv.FormatInt(expiresSec, 10)},
		{"X-Amz-SignedHeaders", signedHeaders},
	}
	canonicalQuery := buildCanonicalQuery(queryPairs)

	canonicalRequest := strings.Join([]string{
		http.MethodPut,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		unsignedPayload,
	}, "\n")

	stringToSign := strings.Join([]string{
		awsAlgorithm,
		amzDate,
		credentialScope,
		sha256HexString(canonicalRequest),
	}, "\n")

	signingKey := deriveSigV4Key(s.cfg.SecretAccessKey, dateStamp, s.cfg.Region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	u.RawQuery = canonicalQuery + "&X-Amz-Signature=" + signature

	return &PresignedUpload{
		Method:  http.MethodPut,
		URL:     u.String(),
		Headers: headers,
		Expires: now.Add(time.Duration(expiresSec) * time.Second),
	}, nil
}

// --- Pure-Go AWS SigV4 Helpers ---

const sha256HexEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func (s *S3Storage) signRequest(req *http.Request, canonicalURI, payloadHash string) {
	now := s.nowFn().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.cfg.Region)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	host := canonicalHost(req.URL, req.Host)

	headerMap := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		headerMap["content-type"] = ct
	}
	if cd := strings.TrimSpace(req.Header.Get("Content-Disposition")); cd != "" {
		headerMap["content-disposition"] = cd
	}
	if rng := strings.TrimSpace(req.Header.Get("Range")); rng != "" {
		headerMap["range"] = rng
	}
	if cs := strings.TrimSpace(req.Header.Get("X-Amz-Copy-Source")); cs != "" {
		headerMap["x-amz-copy-source"] = cs
	}
	if md := strings.TrimSpace(req.Header.Get("X-Amz-Metadata-Directive")); md != "" {
		headerMap["x-amz-metadata-directive"] = md
	}

	keys := make([]string, 0, len(headerMap))
	for k := range headerMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headerMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalQuery := canonicalizeURLQuery(req.URL.Query())
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		awsAlgorithm,
		amzDate,
		credentialScope,
		sha256HexString(canonicalRequest),
	}, "\n")

	signingKey := deriveSigV4Key(s.cfg.SecretAccessKey, dateStamp, s.cfg.Region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		awsAlgorithm, s.cfg.AccessKeyID, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func deriveSigV4Key(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func canonicalHost(u *url.URL, overrideHost string) string {
	host := strings.TrimSpace(overrideHost)
	if host == "" && u != nil {
		host = u.Host
	}
	if host == "" || u == nil {
		return host
	}
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	if (strings.EqualFold(u.Scheme, "https") && port == "443") ||
		(strings.EqualFold(u.Scheme, "http") && port == "80") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return host
}

func encodeBasePath(rawPath string) string {
	trimmed := strings.Trim(rawPath, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		out = append(out, awsURIEncode(p, false))
	}
	if len(out) == 0 {
		return ""
	}
	return "/" + strings.Join(out, "/")
}

func encodeObjectKeyPath(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = awsURIEncode(p, false)
	}
	return strings.Join(parts, "/")
}

func awsURIEncode(s string, keepSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func buildCanonicalQuery(pairs [][2]string) string {
	encoded := make([][2]string, len(pairs))
	for i, p := range pairs {
		encoded[i] = [2]string{awsURIEncode(p[0], false), awsURIEncode(p[1], false)}
	}
	sort.Slice(encoded, func(i, j int) bool {
		if encoded[i][0] != encoded[j][0] {
			return encoded[i][0] < encoded[j][0]
		}
		return encoded[i][1] < encoded[j][1]
	})
	var b strings.Builder
	for i, p := range encoded {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p[0])
		b.WriteByte('=')
		b.WriteString(p[1])
	}
	return b.String()
}

func canonicalizeURLQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	var pairs [][2]string
	for k, vs := range values {
		for _, v := range vs {
			pairs = append(pairs, [2]string{k, v})
		}
	}
	return buildCanonicalQuery(pairs)
}
