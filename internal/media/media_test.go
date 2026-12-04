package media_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/media"
)

func makePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func makeJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 10, G: 200, B: 50, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func makeGIF(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.Black, color.White})
	var buf bytes.Buffer
	if err := gif.Encode(&buf, img, nil); err != nil {
		t.Fatalf("encode gif: %v", err)
	}
	return buf.Bytes()
}

func makeWebPVP8(w, h int) []byte {
	// RIFF + size + WEBP + "VP8 " + chunkSize(10) + 3B tag + 0x9d 0x01 0x2a + LE16 w + LE16 h
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(22))
	buf.WriteString("WEBP")
	buf.WriteString("VP8 ")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(10))
	buf.Write([]byte{0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A})
	_ = binary.Write(&buf, binary.LittleEndian, uint16(w&0x3FFF))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(h&0x3FFF))
	return buf.Bytes()
}

func makeWebPVP8L(w, h int) []byte {
	// RIFF + size + WEBP + "VP8L" + chunkSize(5) + 0x2F + LE32((w-1) | ((h-1)<<14))
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(17))
	buf.WriteString("WEBP")
	buf.WriteString("VP8L")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(5))
	buf.WriteByte(0x2F)
	bits := uint32((w-1)&0x3FFF) | (uint32((h-1)&0x3FFF) << 14)
	_ = binary.Write(&buf, binary.LittleEndian, bits)
	return buf.Bytes()
}

func makeWebPVP8X(w, h int) []byte {
	// RIFF + size + WEBP + "VP8X" + chunkSize(10) + 4B flags + 24-bit LE (w-1) + 24-bit LE (h-1)
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(22))
	buf.WriteString("WEBP")
	buf.WriteString("VP8X")
	_ = binary.Write(&buf, binary.LittleEndian, uint32(10))
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00})
	wm1 := uint32(w - 1)
	hm1 := uint32(h - 1)
	buf.Write([]byte{byte(wm1), byte(wm1 >> 8), byte(wm1 >> 16)})
	buf.Write([]byte{byte(hm1), byte(hm1 >> 8), byte(hm1 >> 16)})
	return buf.Bytes()
}

func makeFTYP(major string, compat ...string) []byte {
	size := uint32(16 + 4*len(compat))
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, size)
	buf.WriteString("ftyp")
	buf.WriteString(major)
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))
	for _, c := range compat {
		buf.WriteString(c)
	}
	return buf.Bytes()
}

func TestSniffAllFormatsAndDimensions(t *testing.T) {
	cases := []struct {
		name     string
		data     []byte
		declared string
		wantKind string
		wantMIME string
		wantExt  string
		wantW    int
		wantH    int
	}{
		{
			name: "JPEG with dimensions", data: makeJPEG(t, 320, 180), declared: "image/jpeg",
			wantKind: media.KindImage, wantMIME: "image/jpeg", wantExt: ".jpg", wantW: 320, wantH: 180,
		},
		{
			name: "PNG with dimensions and generic octet-stream", data: makePNG(t, 640, 480), declared: "application/octet-stream",
			wantKind: media.KindImage, wantMIME: "image/png", wantExt: ".png", wantW: 640, wantH: 480,
		},
		{
			name: "GIF with dimensions", data: makeGIF(t, 128, 64), declared: "image/gif",
			wantKind: media.KindImage, wantMIME: "image/gif", wantExt: ".gif", wantW: 128, wantH: 64,
		},
		{
			name: "WebP VP8 with dimensions", data: makeWebPVP8(800, 600), declared: "image/webp",
			wantKind: media.KindImage, wantMIME: "image/webp", wantExt: ".webp", wantW: 800, wantH: 600,
		},
		{
			name: "WebP VP8L with dimensions", data: makeWebPVP8L(512, 256), declared: "image/webp",
			wantKind: media.KindImage, wantMIME: "image/webp", wantExt: ".webp", wantW: 512, wantH: 256,
		},
		{
			name: "WebP VP8X with dimensions", data: makeWebPVP8X(1920, 1080), declared: "",
			wantKind: media.KindImage, wantMIME: "image/webp", wantExt: ".webp", wantW: 1920, wantH: 1080,
		},
		{
			name: "AVIF ftyp", data: makeFTYP("avif", "mif1", "miaf"), declared: "image/avif",
			wantKind: media.KindImage, wantMIME: "image/avif", wantExt: ".avif",
		},
		{
			name: "MP3 ID3", data: append([]byte("ID3\x03\x00\x00\x00\x00\x00\x00"), make([]byte, 16)...), declared: "audio/mpeg",
			wantKind: media.KindAudio, wantMIME: "audio/mpeg", wantExt: ".mp3",
		},
		{
			name: "MP3 MPEG frame sync", data: []byte{0xFF, 0xFB, 0x90, 0x00, 0x00, 0x00}, declared: "",
			wantKind: media.KindAudio, wantMIME: "audio/mpeg", wantExt: ".mp3",
		},
		{
			name: "OGG", data: []byte("OggS\x00\x02\x00\x00\x00\x00\x00\x00"), declared: "audio/ogg",
			wantKind: media.KindAudio, wantMIME: "audio/ogg", wantExt: ".ogg",
		},
		{
			name: "WAV", data: []byte("RIFF\x24\x00\x00\x00WAVEfmt "), declared: "audio/wav",
			wantKind: media.KindAudio, wantMIME: "audio/wav", wantExt: ".wav",
		},
		{
			name: "M4A audio", data: makeFTYP("M4A ", "mp42", "isom"), declared: "audio/mp4",
			wantKind: media.KindAudio, wantMIME: "audio/mp4", wantExt: ".m4a",
		},
		{
			name: "MP4 video", data: makeFTYP("isom", "iso2", "avc1", "mp41"), declared: "video/mp4",
			wantKind: media.KindVideo, wantMIME: "video/mp4", wantExt: ".mp4",
		},
		{
			name: "WebM video", data: []byte{0x1A, 0x45, 0xDF, 0xA3, 0x88, 0x42, 0x82, 0x84, 'w', 'e', 'b', 'm', 0x00, 0x00}, declared: "video/webm",
			wantKind: media.KindVideo, wantMIME: "video/webm", wantExt: ".webm",
		},
		{
			name: "WebM audio", data: []byte{0x1A, 0x45, 0xDF, 0xA3, 0x88, 0x42, 0x82, 0x84, 'w', 'e', 'b', 'm', 0x00, 0x00}, declared: "audio/webm",
			wantKind: media.KindAudio, wantMIME: "audio/webm", wantExt: ".webm",
		},
		{
			name: "PDF", data: []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"), declared: "application/pdf",
			wantKind: media.KindDocument, wantMIME: "application/pdf", wantExt: ".pdf",
		},
		{
			name: "CSV when declared text/csv", data: []byte("id,name\n1,Alice\n2,Bob\n"), declared: "text/csv; charset=utf-8",
			wantKind: media.KindDocument, wantMIME: "text/csv", wantExt: ".csv",
		},
		{
			name: "Plain text when declared text/plain", data: []byte("Hello OvertCMS!"), declared: "text/plain",
			wantKind: media.KindDocument, wantMIME: "text/plain", wantExt: ".txt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := media.Sniff(tc.data, tc.declared)
			if err != nil {
				t.Fatalf("expected sniff success, got error: %v", err)
			}
			if got.Kind != tc.wantKind || got.MIMEType != tc.wantMIME || got.Extension != tc.wantExt {
				t.Fatalf("got %+v, want kind=%s mime=%s ext=%s", got, tc.wantKind, tc.wantMIME, tc.wantExt)
			}
			if tc.wantW > 0 && (got.Width != tc.wantW || got.Height != tc.wantH) {
				t.Fatalf("got dimensions %dx%d, want %dx%d", got.Width, got.Height, tc.wantW, tc.wantH)
			}
		})
	}
}

func TestSniffRejectionsAndContentMismatch(t *testing.T) {
	pngBytes := makePNG(t, 16, 16)

	// Spoofed Content-Type -> ErrContentMismatch
	mismatchCases := []struct {
		name     string
		data     []byte
		declared string
	}{
		{name: "PNG claiming image/jpeg", data: pngBytes, declared: "image/jpeg"},
		{name: "HTML claiming image/png", data: []byte("<!DOCTYPE html><html><body>pwn</body></html>"), declared: "image/png"},
		{name: "PDF claiming image/png", data: []byte("%PDF-1.7\n"), declared: "image/png"},
		{name: "MP3 claiming video/mp4", data: []byte("ID3\x03\x00\x00\x00\x00\x00\x00"), declared: "video/mp4"},
	}
	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := media.Sniff(tc.data, tc.declared)
			if !errors.Is(err, media.ErrContentMismatch) {
				t.Fatalf("expected ErrContentMismatch, got %v", err)
			}
		})
	}

	// Executables, scripts, SVG, HTML -> ErrUnsupportedMediaType
	forbiddenCases := []struct {
		name     string
		data     []byte
		declared string
	}{
		{name: "PE/MZ executable", data: []byte("MZ\x90\x00\x03\x00\x00\x00"), declared: "application/octet-stream"},
		{name: "ELF binary", data: []byte("\x7fELF\x02\x01\x01\x00"), declared: ""},
		{name: "Mach-O binary", data: []byte{0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01}, declared: ""},
		{name: "Shebang script", data: []byte("#!/bin/sh\nrm -rf /\n"), declared: "text/plain"},
		{name: "SVG inline", data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), declared: "image/svg+xml"},
		{name: "XML-prefixed SVG", data: []byte(`<?xml version="1.0"?><svg></svg>`), declared: ""},
		{name: "HTML document", data: []byte(`<html><body>hello</body></html>`), declared: "text/html"},
		{name: "Script tag in text/plain", data: []byte(`hello <script>alert(1)</script>`), declared: "text/plain"},
		{name: "Text with NUL byte", data: []byte("col1,col2\x00\n1,2"), declared: "text/csv"},
		{name: "Plain text without text declaration", data: []byte("just some plain text"), declared: ""},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := media.Sniff(tc.data, tc.declared)
			if !errors.Is(err, media.ErrUnsupportedMediaType) {
				t.Fatalf("expected ErrUnsupportedMediaType, got %v", err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func TestSSRFSecuritySuite(t *testing.T) {
	ctx := context.Background()
	fetcher := media.NewSafeFetcher()
	if fetcher.AllowPrivateForTest {
		t.Fatal("production SafeFetcher MUST default AllowPrivateForTest=false")
	}

	// 1. Blocked URLs, schemes, private/loopback/metadata/IPv4-mapped IPv6 addresses.
	blockedURLs := []string{
		"http://127.0.0.1/secret.png",
		"http://localhost/secret.png",
		"http://sub.localhost/secret.png",
		"http://[::1]/secret.png",
		"http://[::ffff:127.0.0.1]/secret.png",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal.png",
		"http://172.16.0.1/internal.png",
		"http://192.168.1.1/router.png",
		"http://100.64.0.1/cgnat.png",
		"http://0.0.0.0/unspec.png",
		"file:///etc/passwd",
		"ftp://example.com/file.png",
		"gopher://127.0.0.1:6379/_INFO",
		"data:image/png;base64,iVBORw0KGgo=",
	}
	for _, rawURL := range blockedURLs {
		t.Run("block_"+rawURL, func(t *testing.T) {
			_, err := fetcher.Fetch(ctx, rawURL, 1024*1024)
			if !errors.Is(err, media.ErrSSRFBlocked) {
				t.Fatalf("expected ErrSSRFBlocked for %q, got %v", rawURL, err)
			}
		})
	}

	// 2. DNS resolution returning non-public IPs (defeating DNS rebinding / split-horizon).
	dnsBlockedIPs := []string{"127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "10.1.2.3", "fc00::1"}
	for _, ipStr := range dnsBlockedIPs {
		t.Run("dns_resolves_"+ipStr, func(t *testing.T) {
			f := media.NewSafeFetcher()
			f.LookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP(ipStr)}}, nil
			}
			_, err := f.Fetch(ctx, "http://evil-rebind.example.com/pic.png", 1024*1024)
			if !errors.Is(err, media.ErrSSRFBlocked) {
				t.Fatalf("expected ErrSSRFBlocked when DNS returns %s, got %v", ipStr, err)
			}
		})
	}

	// 3. Redirect to loopback (302 -> http://127.0.0.1/secret) MUST be blocked!
	t.Run("redirect_to_loopback_blocked", func(t *testing.T) {
		f := media.NewSafeFetcher()
		f.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "public.example.com" {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"http://127.0.0.1/metadata.png"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			}
			t.Fatalf("fetcher must never reach redirected loopback host %s", r.URL.String())
			return nil, nil
		})
		_, err := f.Fetch(ctx, "https://public.example.com/start.png", 1024*1024)
		if !errors.Is(err, media.ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked on redirect to loopback, got %v", err)
		}
	})

	// 4. Exceeding max 3 redirects MUST fail with ErrTooManyRedirects!
	t.Run("too_many_redirects_blocked", func(t *testing.T) {
		hops := 0
		f := media.NewSafeFetcher()
		f.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hops++
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://public.example.com/hop-" + string(rune('0'+hops))}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		})
		_, err := f.Fetch(ctx, "https://public.example.com/hop-0", 1024*1024)
		if !errors.Is(err, media.ErrTooManyRedirects) {
			t.Fatalf("expected ErrTooManyRedirects after >3 hops, got %v", err)
		}
		if hops > 4 {
			t.Fatalf("expected redirect stop at <=4 requests (initial + 3 redirects), got %d", hops)
		}
	})

	// 5. Oversized streaming body (unknown Content-Length) fails with ErrMediaTooLarge!
	t.Run("oversized_stream_rejected", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			// Flush chunked body exceeding 1024 bytes without Content-Length.
			flusher, _ := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("A"), 512)
			for i := 0; i < 5; i++ {
				_, _ = w.Write(chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))
		defer ts.Close()

		testFetcher := media.NewSafeFetcher()
		testFetcher.AllowPrivateForTest = true
		_, err := testFetcher.Fetch(ctx, ts.URL+"/big.png", 1024)
		if !errors.Is(err, media.ErrMediaTooLarge) {
			t.Fatalf("expected ErrMediaTooLarge, got %v", err)
		}
	})
}

func TestLocalStorageCRUDAndTraversalGuard(t *testing.T) {
	ctx := context.Background()
	st, err := media.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("new local storage: %v", err)
	}

	pngBytes := makePNG(t, 40, 30)
	key := "site-1/asset-1.png"

	if err := st.Put(ctx, key, pngBytes, "image/png"); err != nil {
		t.Fatalf("put: %v", err)
	}
	size, err := st.Stat(ctx, key)
	if err != nil || size != int64(len(pngBytes)) {
		t.Fatalf("stat: size=%d want=%d err=%v", size, len(pngBytes), err)
	}
	head, err := st.ReadHead(ctx, key, 16)
	if err != nil || len(head) != 16 || !bytes.Equal(head, pngBytes[:16]) {
		t.Fatalf("readhead mismatch: len=%d err=%v", len(head), err)
	}
	rc, err := st.Get(ctx, key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	gotAll, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotAll, pngBytes) {
		t.Fatal("get bytes mismatch")
	}

	// Path traversal must be rejected.
	for _, badKey := range []string{"../escape.png", "site-1/../../etc/passwd", "/absolute.png", `a\b.png`} {
		if err := st.Put(ctx, badKey, []byte("x"), "image/png"); !errors.Is(err, media.ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for %q, got %v", badKey, err)
		}
	}

	if err := st.Delete(ctx, key); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.Stat(ctx, key); !errors.Is(err, media.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestS3StorageSigV4Mock(t *testing.T) {
	ctx := context.Background()

	var (
		mu       sync.Mutex
		objects  = map[string][]byte{}
		authSeen = map[string]string{}
	)

	mockS3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		key := strings.TrimPrefix(r.URL.Path, "/")
		if auth := r.Header.Get("Authorization"); auth != "" {
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") ||
				!strings.Contains(auth, "Credential=AKIAEXAMPLE/20261125/us-east-1/s3/aws4_request") ||
				!strings.Contains(auth, "Signature=") {
				http.Error(w, "invalid sigv4 auth header: "+auth, http.StatusForbidden)
				return
			}
			authSeen[r.Method+" "+r.URL.Path] = auth
		} else {
			// Must be query-string presigned request.
			q := r.URL.Query()
			if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
				!strings.Contains(q.Get("X-Amz-Credential"), "AKIAEXAMPLE/20261125/us-east-1/s3/aws4_request") ||
				q.Get("X-Amz-Signature") == "" {
				http.Error(w, "missing sigv4 auth", http.StatusForbidden)
				return
			}
		}

		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects[key] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			data, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", stringFromInt(len(data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=0-") {
				var end int
				if _, err := parseRangeEnd(rng, &end); err == nil {
					if end+1 < len(data) {
						data = data[:end+1]
					}
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(data)
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer mockS3.Close()

	fixedNow := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	s3, err := media.NewS3Storage(media.S3Config{
		Endpoint:        mockS3.URL,
		Region:          "us-east-1",
		Bucket:          "overt-bucket",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		ForcePathStyle:  true,
		Now:             func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("new s3 storage: %v", err)
	}

	payload := makePNG(t, 64, 64)
	key := "site1/img1.png"

	if err := s3.Put(ctx, key, payload, "image/png"); err != nil {
		t.Fatalf("s3 put: %v", err)
	}
	sz, err := s3.Stat(ctx, key)
	if err != nil || sz != int64(len(payload)) {
		t.Fatalf("s3 stat: sz=%d want=%d err=%v", sz, len(payload), err)
	}
	head, err := s3.ReadHead(ctx, key, 16)
	if err != nil || len(head) != 16 || !bytes.Equal(head, payload[:16]) {
		t.Fatalf("s3 readhead: len=%d err=%v", len(head), err)
	}
	rc, err := s3.Get(ctx, key)
	if err != nil {
		t.Fatalf("s3 get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("s3 get payload mismatch")
	}

	// Verify PresignPut query parameters and perform actual PUT via the presigned URL!
	presigned, err := s3.PresignPut(ctx, "site1/presigned.png", "image/png", int64(len(payload)), 10*time.Minute)
	if err != nil {
		t.Fatalf("s3 presign put: %v", err)
	}
	parsedURL, err := url.Parse(presigned.URL)
	if err != nil {
		t.Fatalf("parse presigned url: %v", err)
	}
	q := parsedURL.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
		q.Get("X-Amz-Date") != "20261125T120000Z" ||
		q.Get("X-Amz-Expires") != "600" ||
		q.Get("X-Amz-SignedHeaders") != "content-length;content-type;host" ||
		len(q.Get("X-Amz-Signature")) != 64 {
		t.Fatalf("unexpected presigned query params: %v", q)
	}
	if presigned.Headers["Content-Length"] != strconv.Itoa(len(payload)) {
		t.Fatalf("expected Content-Length header %d, got %q", len(payload), presigned.Headers["Content-Length"])
	}

	putReq, _ := http.NewRequestWithContext(ctx, presigned.Method, presigned.URL, bytes.NewReader(payload))
	for k, v := range presigned.Headers {
		putReq.Header.Set(k, v)
	}
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT failed: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()

	if err := s3.Delete(ctx, key); err != nil {
		t.Fatalf("s3 delete: %v", err)
	}
	if _, err := s3.Stat(ctx, key); !errors.Is(err, media.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after s3 delete, got %v", err)
	}
}

func TestMediaValidationEdgeCases(t *testing.T) {
	ctx := context.Background()

	t.Run("SSRF blocks new reserved CIDRs, IPv6 zones, and hides internal IP in error", func(t *testing.T) {
		for _, ipStr := range []string{
			"::127.0.0.1",        // ::/96
			"::ffff:0:127.0.0.1", // ::ffff:0:0:0/96
			"2002:7f00:1::1",     // 2002::/16
			"2001::1",            // 2001::/23 (Teredo)
			"192.88.99.1",        // 192.88.99.0/24
		} {
			if media.IsPublicIP(net.ParseIP(ipStr)) {
				t.Errorf("expected IsPublicIP(%s) == false", ipStr)
			}
		}

		f := media.NewSafeFetcher()
		defer f.CloseIdleConnections()

		// IPv6 literal with zone ID must be blocked
		for _, zoned := range []string{
			"http://[fe80::1%25eth0]/a.png",
			"http://[2001:4860:4860::8888%25eth0]/a.png",
		} {
			if _, err := f.Fetch(ctx, zoned, 1024); !errors.Is(err, media.ErrSSRFBlocked) {
				t.Fatalf("expected ErrSSRFBlocked for zoned IPv6 %q, got %v", zoned, err)
			}
		}

		// DNS resolution to private IP must NOT leak exact IP in error message
		f.LookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("10.99.88.77")}}, nil
		}
		_, err := f.Fetch(ctx, "http://internal.example.com/a.png", 1024)
		if !errors.Is(err, media.ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked, got %v", err)
		}
		if strings.Contains(err.Error(), "10.99.88.77") {
			t.Fatalf("error message leaked internal IP: %v", err)
		}
		if !strings.Contains(err.Error(), "host resolved to a disallowed IP address") {
			t.Fatalf("expected generic SSRF error message, got: %v", err)
		}
	})

	t.Run("Sniffer rejects corrupt image headers, NUL-padded HTML/SVG, and expanded XSS in text", func(t *testing.T) {
		corruptCases := []struct {
			name string
			data []byte
			mime string
		}{
			{"corrupt JPEG", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01}, "image/jpeg"},
			{"corrupt PNG", []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00}, "image/png"},
			{"corrupt GIF", []byte("GIF89a\x00"), "image/gif"},
			{"corrupt WebP", []byte("RIFF\x10\x00\x00\x00WEBPbad!"), "image/webp"},
			{"NUL-padded script", []byte("\x00\x00<script>alert(1)</script>"), "application/octet-stream"},
			{"UTF16-like NUL script", []byte("<\x00s\x00c\x00r\x00i\x00p\x00t\x00>"), "application/octet-stream"},
			{"text with img tag", []byte(`hello <img src=x>`), "text/plain"},
			{"text with iframe tag", []byte(`hello <iframe src=x>`), "text/plain"},
			{"text with onerror", []byte(`a,b\n1,onerror=alert(1)`), "text/csv"},
			{"text with onload", []byte(`onload=alert(1)`), "text/plain"},
			{"text with object", []byte(`<object data=x>`), "text/plain"},
			{"text with embed", []byte(`<embed src=x>`), "text/plain"},
			{"text with details", []byte(`<details open>`), "text/plain"},
			{"text with body", []byte(`<body>hi</body>`), "text/plain"},
			{"text with meta", []byte(`<meta http-equiv=refresh>`), "text/plain"},
		}
		for _, tc := range corruptCases {
			if _, err := media.Sniff(tc.data, tc.mime); !errors.Is(err, media.ErrUnsupportedMediaType) {
				t.Errorf("%s: expected ErrUnsupportedMediaType, got %v", tc.name, err)
			}
		}
	})

	t.Run("LocalStorage blocks symlink escapes and supports CopyObject", func(t *testing.T) {
		base := t.TempDir()
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(base, "escape")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "missing.txt"), filepath.Join(base, "dangle.txt")); err != nil {
			t.Fatal(err)
		}

		st, err := media.NewLocalStorage(base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Get(ctx, "escape/secret.txt"); !errors.Is(err, media.ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey on symlink directory escape, got %v", err)
		}
		if err := st.Put(ctx, "escape/new.txt", []byte("x"), "text/plain"); !errors.Is(err, media.ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey on Put through symlink dir, got %v", err)
		}
		if err := st.Put(ctx, "dangle.txt", []byte("x"), "text/plain"); !errors.Is(err, media.ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey on dangling symlink, got %v", err)
		}

		var staging media.StagingStorage = st
		if err := st.Put(ctx, "staging/a.bin", []byte("hello-copy"), "application/octet-stream"); err != nil {
			t.Fatal(err)
		}
		if err := staging.CopyObject(ctx, "staging/a.bin", "final/b.bin"); err != nil {
			t.Fatalf("CopyObject failed: %v", err)
		}
		rc, err := st.Get(ctx, "final/b.bin")
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "hello-copy" {
			t.Fatalf("copied data mismatch: %q", string(got))
		}
	})

	t.Run("S3 disables redirects, encodes basePath, normalizes default port, and supports CopyObject", func(t *testing.T) {
		var (
			mu         sync.Mutex
			copySource string
			seenPath   string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			seenPath = r.URL.EscapedPath()
			if r.URL.Path == "/my prefix/bkt/redirect-me" {
				http.Redirect(w, r, "http://127.0.0.1/secret", http.StatusFound)
				return
			}
			if cs := r.Header.Get("X-Amz-Copy-Source"); cs != "" {
				copySource = cs
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<CopyObjectResult><ETag>"abc"</ETag></CopyObjectResult>`))
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		s3, err := media.NewS3Storage(media.S3Config{
			Endpoint:        srv.URL + "/my prefix",
			Region:          "us-east-1",
			Bucket:          "bkt",
			AccessKeyID:     "AKIA",
			SecretAccessKey: "SECRET",
			ForcePathStyle:  true,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Redirect must NOT be followed
		if _, err := s3.Get(ctx, "redirect-me"); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
			t.Fatalf("expected HTTP 302 error without following redirect, got %v", err)
		}

		// CopyObject + StagingStorage interface + basePath SigV4 encoding
		var staging media.StagingStorage = s3
		if err := staging.CopyObject(ctx, "staged/a.png", "final/b.png"); err != nil {
			t.Fatalf("s3 CopyObject failed: %v", err)
		}
		mu.Lock()
		gotCS, gotPath := copySource, seenPath
		mu.Unlock()
		if gotCS != "/bkt/staged/a.png" {
			t.Fatalf("unexpected X-Amz-Copy-Source: %q", gotCS)
		}
		if !strings.HasPrefix(gotPath, "/my%20prefix/bkt/final/b.png") {
			t.Fatalf("expected SigV4-encoded basePath, got %q", gotPath)
		}

		// Default port :443 normalization in presigned URL host signing
		s3HTTPS, err := media.NewS3Storage(media.S3Config{
			Endpoint:        "https://s3.us-east-1.amazonaws.com:443",
			Region:          "us-east-1",
			Bucket:          "bkt",
			AccessKeyID:     "AKIA",
			SecretAccessKey: "SECRET",
			ForcePathStyle:  true,
			Now:             func() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatal(err)
		}
		s3HTTPSNoPort, _ := media.NewS3Storage(media.S3Config{
			Endpoint:        "https://s3.us-east-1.amazonaws.com",
			Region:          "us-east-1",
			Bucket:          "bkt",
			AccessKeyID:     "AKIA",
			SecretAccessKey: "SECRET",
			ForcePathStyle:  true,
			Now:             func() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) },
		})
		p1, err := s3HTTPS.PresignPut(ctx, "k.png", "image/png", 100, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		p2, err := s3HTTPSNoPort.PresignPut(ctx, "k.png", "image/png", 100, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		u1, _ := url.Parse(p1.URL)
		u2, _ := url.Parse(p2.URL)
		if u1.Query().Get("X-Amz-Signature") != u2.Query().Get("X-Amz-Signature") {
			t.Fatalf("expected :443 default port normalized to identical SigV4 signature: %s vs %s", u1.Query().Get("X-Amz-Signature"), u2.Query().Get("X-Amz-Signature"))
		}
	})
}

func TestS3CopyObjectHTTP200ErrorCheck(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{
			name:    "HTTP 200 XML Error rejected",
			body:    `<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>We encountered an internal error.</Message></Error>`,
			wantErr: true,
		},
		{
			name:    "HTTP 200 namespaced XML Error rejected",
			body:    `<Error xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Code>SlowDown</Code></Error>`,
			wantErr: true,
		},
		{
			name:    "HTTP 200 empty body without CopyObjectResult rejected",
			body:    ``,
			wantErr: true,
		},
		{
			name:    "HTTP 200 CopyObjectResult succeeds",
			body:    `<?xml version="1.0" encoding="UTF-8"?><CopyObjectResult><ETag>"abc"</ETag></CopyObjectResult>`,
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			s3, err := media.NewS3Storage(media.S3Config{
				Endpoint:        srv.URL,
				Region:          "us-east-1",
				Bucket:          "bkt",
				AccessKeyID:     "AKIA",
				SecretAccessKey: "SECRET",
				ForcePathStyle:  true,
			})
			if err != nil {
				t.Fatalf("NewS3Storage: %v", err)
			}

			err = s3.CopyObject(ctx, "staging/src.png", "final/dst.png")
			if tc.wantErr && err == nil {
				t.Fatalf("expected CopyObject error for body %q, got nil", tc.body)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected CopyObject success for body %q, got %v", tc.body, err)
			}
		})
	}
}

func makeAVIFWithISPE(w, h uint32) []byte {
	ftyp := makeFTYP("avif", "mif1", "miaf")
	// ispe FullBox: size(20) + "ispe" + version/flags(4) + width(4) + height(4)
	var ispe bytes.Buffer
	_ = binary.Write(&ispe, binary.BigEndian, uint32(20))
	ispe.WriteString("ispe")
	_ = binary.Write(&ispe, binary.BigEndian, uint32(0))
	_ = binary.Write(&ispe, binary.BigEndian, w)
	_ = binary.Write(&ispe, binary.BigEndian, h)

	// ipco box wrapping ispe
	var ipco bytes.Buffer
	_ = binary.Write(&ipco, binary.BigEndian, uint32(8+ispe.Len()))
	ipco.WriteString("ipco")
	ipco.Write(ispe.Bytes())

	// iprp box wrapping ipco
	var iprp bytes.Buffer
	_ = binary.Write(&iprp, binary.BigEndian, uint32(8+ipco.Len()))
	iprp.WriteString("iprp")
	iprp.Write(ipco.Bytes())

	// meta FullBox wrapping iprp
	var meta bytes.Buffer
	_ = binary.Write(&meta, binary.BigEndian, uint32(12+iprp.Len()))
	meta.WriteString("meta")
	_ = binary.Write(&meta, binary.BigEndian, uint32(0))
	meta.Write(iprp.Bytes())

	out := make([]byte, 0, len(ftyp)+meta.Len())
	out = append(out, ftyp...)
	out = append(out, meta.Bytes()...)
	return out
}

func makeJPEGWithAPP1Padding(t *testing.T, w, h, padBytes int, comment []byte) []byte {
	t.Helper()
	raw := makeJPEG(t, w, h)
	// Insert APP1 (0xFF 0xE1) segments right after SOI (0xFF 0xD8).
	var out bytes.Buffer
	out.Write(raw[:2])
	remaining := padBytes
	first := true
	for remaining > 0 {
		segPayload := remaining
		if segPayload > 60000 {
			segPayload = 60000
		}
		seg := bytes.Repeat([]byte("A"), segPayload)
		if first && len(comment) > 0 && len(comment) < len(seg) {
			copy(seg, comment)
			first = false
		}
		out.Write([]byte{0xFF, 0xE1})
		_ = binary.Write(&out, binary.BigEndian, uint16(len(seg)+2))
		out.Write(seg)
		remaining -= segPayload
	}
	out.Write(raw[2:])
	return out.Bytes()
}

func TestMediaPipelineSecurityAndStorage(t *testing.T) {
	ctx := context.Background()

	t.Run("Sniffer binary-first eliminates EXIF/XMP/PDF false positives and fixes MZ text", func(t *testing.T) {
		jpgWithXMP := makeJPEGWithAPP1Padding(t, 120, 90, 256, []byte(`<x:xmpmeta><svg><script>x</script></svg></x:xmpmeta>`))
		res, err := media.Sniff(jpgWithXMP, "image/jpeg")
		if err != nil {
			t.Fatalf("valid JPEG with XMP/SVG metadata rejected: %v", err)
		}
		if res.Width != 120 || res.Height != 90 || res.MIMEType != "image/jpeg" {
			t.Fatalf("unexpected JPEG sniff result: %+v", res)
		}

		pdfWithHTML := []byte("%PDF-1.7\n1 0 obj\n(Example <html and <script text in PDF)\nendobj\n")
		res, err = media.Sniff(pdfWithHTML, "application/pdf")
		if err != nil || res.MIMEType != "application/pdf" {
			t.Fatalf("valid PDF mentioning HTML rejected: res=%+v err=%v", res, err)
		}

		mzText, err := media.Sniff([]byte("MZ-2026,Quarterly Report\n1,100\n"), "text/csv")
		if err != nil || mzText.MIMEType != "text/csv" {
			t.Fatalf("valid CSV starting with MZ rejected: res=%+v err=%v", mzText, err)
		}
		if _, err := media.Sniff([]byte("MZ\x90\x00\x03\x00"), "text/plain"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("binary MZ disguised as text/plain should fail, got %v", err)
		}
	})

	t.Run("Sniffer catches >4KiB polyglots, tightened XSS, streaming text >64KiB, WebP overflow, bombs, AVIF ispe, MKV", func(t *testing.T) {
		polyglot := append(bytes.Repeat([]byte(" "), 5000), []byte(`<script>alert(1)</script>`)...)
		if _, err := media.Sniff(polyglot, "text/plain"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected >4KiB polyglot rejected, got %v", err)
		}

		for _, payload := range []string{
			`<style>body{background:url(javascript:alert(1))}</style>`,
			`<math><mtext></mtext></math>`,
			`click <a href="javascript:alert(1)">here</a>`,
			`x onerror = alert(1)`,
			`x onfocus	= alert(1)`,
			`<video onplay=alert(1)>`,
			`<input autofocus onfocus=alert(1)>`,
		} {
			if _, err := media.Sniff([]byte(payload), "text/plain"); !errors.Is(err, media.ErrUnsupportedMediaType) {
				t.Errorf("expected XSS text %q rejected, got %v", payload, err)
			}
		}

		// Streaming full-body text check catches payload placed past 64 KiB across chunk boundary.
		bigBad := append(bytes.Repeat([]byte("clean line\n"), 7000), []byte(`<script>alert(1)</script>`)...)
		if err := media.ValidateSafeUTF8TextStream(bytes.NewReader(bigBad)); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected >64KiB text script rejected, got %v", err)
		}
		bigGood := bytes.Repeat([]byte("héllo,world\n"), 8000)
		if err := media.ValidateSafeUTF8TextStream(bytes.NewReader(bigGood)); err != nil {
			t.Fatalf("expected clean >64KiB UTF-8 text accepted, got %v", err)
		}

		// Streaming JPEG fallback handles >256 KiB EXIF before SOF.
		bigExifJPG := makeJPEGWithAPP1Padding(t, 300, 200, 300*1024, nil)
		jRes, err := media.SniffJPEGStream(bytes.NewReader(bigExifJPG), "image/jpeg")
		if err != nil || jRes.Width != 300 || jRes.Height != 200 {
			t.Fatalf("SniffJPEGStream failed: res=%+v err=%v", jRes, err)
		}

		// WebP 0xFFFFFFFF chunkSize must NOT panic on any architecture.
		badWebP := []byte{
			'R', 'I', 'F', 'F', 0x20, 0x00, 0x00, 0x00,
			'W', 'E', 'B', 'P',
			'A', 'N', 'I', 'M', 0xFF, 0xFF, 0xFF, 0xFF,
			0x00, 0x00, 0x00, 0x00,
		}
		if _, err := media.Sniff(badWebP, "image/webp"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected corrupt WebP rejected safely, got %v", err)
		}

		// WebP VP8X dimension bomb (> MaxImageDimension) rejected.
		if _, err := media.Sniff(makeWebPVP8X(40000, 40000), "image/webp"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected WebP dimension bomb rejected, got %v", err)
		}

		// AVIF ispe dimensions extracted & bomb rejected.
		avifRes, err := media.Sniff(makeAVIFWithISPE(1280, 720), "image/avif")
		if err != nil || avifRes.Width != 1280 || avifRes.Height != 720 {
			t.Fatalf("expected AVIF 1280x720, got %+v err=%v", avifRes, err)
		}
		if _, err := media.Sniff(makeAVIFWithISPE(40000, 40000), "image/avif"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected AVIF dimension bomb rejected, got %v", err)
		}

		// Matroska MKV rejected as WebM.
		mkv := []byte{0x1A, 0x45, 0xDF, 0xA3, 0x8C, 0x42, 0x82, 0x88, 'm', 'a', 't', 'r', 'o', 's', 'k', 'a'}
		if _, err := media.Sniff(mkv, "video/webm"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected Matroska EBML rejected as WebM, got %v", err)
		}
	})

	t.Run("SSRF IPv6 Global Unicast, userinfo, DisableCompression, and UTF-8 filename truncation", func(t *testing.T) {
		for _, blocked := range []string{"3fff::1", "5f00::1", "fe00::1", "100:0:0:1::1", "64:ff9b::1", "fc00::1"} {
			if media.IsPublicIP(net.ParseIP(blocked)) {
				t.Errorf("expected IsPublicIP(%s) == false", blocked)
			}
		}
		if !media.IsPublicIP(net.ParseIP("2606:4700:4700::1111")) {
			t.Error("expected public IPv6 2606:4700:4700::1111 to be allowed")
		}

		f := media.NewSafeFetcher()
		defer f.CloseIdleConnections()
		if _, err := f.Fetch(ctx, "https://user:pass@public.example.com/a.png", 1024); !errors.Is(err, media.ErrSSRFBlocked) {
			t.Fatalf("expected URL with userinfo blocked, got %v", err)
		}

		// Verify fetcher disables transparent gzip compression (does not send Accept-Encoding: gzip).
		var seenAcceptEncoding string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenAcceptEncoding = r.Header.Get("Accept-Encoding")
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(makePNG(t, 8, 8))
		}))
		defer srv.Close()
		tf := media.NewSafeFetcher()
		tf.AllowPrivateForTest = true
		if _, err := tf.Fetch(ctx, srv.URL+"/img.png", 1024*1024); err != nil {
			t.Fatalf("fetch failed: %v", err)
		}
		if strings.Contains(strings.ToLower(seenAcceptEncoding), "gzip") {
			t.Fatalf("expected DisableCompression=true (no Accept-Encoding: gzip), got %q", seenAcceptEncoding)
		}

		// UTF-8 rune-safe byte truncation never splits multi-byte characters.
		longUTF8 := strings.Repeat("é", 200) // 400 bytes
		trunc := media.TruncateUTF8Bytes(longUTF8, 255)
		if len(trunc) > 255 || len(trunc)%2 != 0 {
			t.Fatalf("invalid UTF-8 truncation: len=%d", len(trunc))
		}
	})

	t.Run("S3Storage CopyObjectWithMetadata, PutStream unknown size, Stat missing CL, ReadHead 416, Bucket validation", func(t *testing.T) {
		var (
			mu                sync.Mutex
			gotDirective      string
			gotContentType    string
			gotDisposition    string
			gotSignedHeaders  string
			gotPutContentLen  int64
			gotPutTransferEnc []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
				gotDirective = r.Header.Get("X-Amz-Metadata-Directive")
				gotContentType = r.Header.Get("Content-Type")
				gotDisposition = r.Header.Get("Content-Disposition")
				gotSignedHeaders = r.Header.Get("Authorization")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<CopyObjectResult><ETag>"1"</ETag></CopyObjectResult>`))
			case r.Method == http.MethodPut:
				gotPutContentLen = r.ContentLength
				gotPutTransferEnc = append([]string(nil), r.TransferEncoding...)
				_, _ = io.ReadAll(r.Body)
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodHead && strings.HasSuffix(r.URL.Path, "no-cl.bin"):
				// Hijack or send HTTP 200 without Content-Length via chunked flush? HEAD has no body; omit header.
				w.Header()["Content-Length"] = nil
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "empty.bin"):
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		// Bucket validation & IP-literal virtual-host check.
		if _, err := media.NewS3Storage(media.S3Config{
			Endpoint: srv.URL, Bucket: "bad/bucket", AccessKeyID: "A", SecretAccessKey: "B", ForcePathStyle: true,
		}); err == nil {
			t.Fatal("expected invalid bucket with slash to fail")
		}
		if _, err := media.NewS3Storage(media.S3Config{
			Endpoint: srv.URL, Bucket: "valid-bucket", AccessKeyID: "A", SecretAccessKey: "B", ForcePathStyle: false,
		}); err == nil {
			t.Fatal("expected IP-literal endpoint without ForcePathStyle to fail")
		}

		s3, err := media.NewS3Storage(media.S3Config{
			Endpoint: srv.URL, Region: "us-east-1", Bucket: "bkt", AccessKeyID: "AKIA", SecretAccessKey: "SECRET", ForcePathStyle: true,
		})
		if err != nil {
			t.Fatalf("NewS3Storage: %v", err)
		}

		// CopyObjectWithMetadata sends X-Amz-Metadata-Directive: REPLACE and signs it.
		var metaStager media.MetadataStagingStorage = s3
		if err := metaStager.CopyObjectWithMetadata(ctx, "staging/a.pdf", "final/a.pdf", "application/pdf", "attachment"); err != nil {
			t.Fatalf("CopyObjectWithMetadata: %v", err)
		}
		mu.Lock()
		if gotDirective != "REPLACE" || gotContentType != "application/pdf" || gotDisposition != "attachment" {
			t.Fatalf("unexpected CopyObject metadata headers: directive=%q ct=%q cd=%q", gotDirective, gotContentType, gotDisposition)
		}
		if !strings.Contains(gotSignedHeaders, "x-amz-metadata-directive") || !strings.Contains(gotSignedHeaders, "content-disposition") {
			t.Fatalf("expected metadata headers signed in SigV4 Authorization: %q", gotSignedHeaders)
		}
		mu.Unlock()

		// PutStream with unknown size (-1) computes exact Content-Length instead of chunked UNSIGNED-PAYLOAD.
		payload := []byte("streamed-without-known-size")
		if err := s3.PutStream(ctx, "site/stream.bin", bytes.NewReader(payload), -1, "application/octet-stream"); err != nil {
			t.Fatalf("PutStream unknown size: %v", err)
		}
		mu.Lock()
		if gotPutContentLen != int64(len(payload)) || len(gotPutTransferEnc) != 0 {
			t.Fatalf("expected exact Content-Length=%d and no chunked encoding, got cl=%d te=%v", len(payload), gotPutContentLen, gotPutTransferEnc)
		}
		mu.Unlock()

		// ReadHead on 416 returns empty slice, nil.
		head, err := s3.ReadHead(ctx, "empty.bin", 64)
		if err != nil || len(head) != 0 {
			t.Fatalf("expected empty head on 416, got len=%d err=%v", len(head), err)
		}

		// Stat returns error when HTTP 200 omits valid Content-Length (must not silently return 0, nil).
		s3NoCL, err := media.NewS3Storage(media.S3Config{
			Endpoint:        "https://s3.us-east-1.amazonaws.com",
			Region:          "us-east-1",
			Bucket:          "bkt",
			AccessKeyID:     "AKIA",
			SecretAccessKey: "SECRET",
			ForcePathStyle:  true,
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						ContentLength: -1,
						Header:        http.Header{},
						Body:          io.NopCloser(strings.NewReader("")),
						Request:       r,
					}, nil
				}),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s3NoCL.Stat(ctx, "site/missing-cl.bin"); err == nil {
			t.Fatal("expected Stat error when HTTP 200 lacks Content-Length")
		}

		// PresignPut rejects negative size.
		if _, err := s3.PresignPut(ctx, "k.png", "image/png", -5, time.Minute); err == nil {
			t.Fatal("expected error for negative PresignPut size")
		}
	})

	t.Run("LocalStorage rejects directories, honors ctx cancel, and prunes empty staging dirs", func(t *testing.T) {
		base := t.TempDir()
		st, err := media.NewLocalStorage(base)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Put(ctx, "_staging/site1/asset1/nonce.png", []byte("abc"), "image/png"); err != nil {
			t.Fatal(err)
		}
		// Directory lookup must return ErrNotFound.
		if _, err := st.Stat(ctx, "_staging/site1/asset1"); !errors.Is(err, media.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for Stat on directory, got %v", err)
		}
		if _, err := st.Get(ctx, "_staging/site1/asset1"); !errors.Is(err, media.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for Get on directory, got %v", err)
		}
		// Delete prunes empty staging directories.
		if err := st.Delete(ctx, "_staging/site1/asset1/nonce.png"); err != nil {
			t.Fatal(err)
		}
		if _, statErr := os.Stat(filepath.Join(base, "_staging", "site1", "asset1")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected empty staging asset dir pruned, statErr=%v", statErr)
		}
		// Canceled context during PutStream fails cleanly.
		cancelCtx, cancel := context.WithCancel(ctx)
		cancel()
		if err := st.PutStream(cancelCtx, "site1/cancelled.bin", bytes.NewReader([]byte("data")), 4, "application/octet-stream"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func stringFromInt(n int) string {
	return string(bytes.TrimSpace([]byte(fmtInt(n))))
}

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func parseRangeEnd(rng string, end *int) (int, error) {
	rest := strings.TrimPrefix(rng, "bytes=0-")
	v := 0
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return 0, errors.New("invalid range")
		}
		v = v*10 + int(rest[i]-'0')
	}
	*end = v
	return v, nil
}

type chunkedSliceReader struct {
	chunks [][]byte
	idx    int
}

func (r *chunkedSliceReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	c := r.chunks[r.idx]
	r.idx++
	n := copy(p, c)
	return n, nil
}

func makeAVIFWithMultipleISPE(dims [][2]uint32) []byte {
	ftyp := makeFTYP("avif", "mif1", "miaf")
	var ipcoPayload bytes.Buffer
	for _, d := range dims {
		_ = binary.Write(&ipcoPayload, binary.BigEndian, uint32(20))
		ipcoPayload.WriteString("ispe")
		_ = binary.Write(&ipcoPayload, binary.BigEndian, uint32(0))
		_ = binary.Write(&ipcoPayload, binary.BigEndian, d[0])
		_ = binary.Write(&ipcoPayload, binary.BigEndian, d[1])
	}

	var ipco bytes.Buffer
	_ = binary.Write(&ipco, binary.BigEndian, uint32(8+ipcoPayload.Len()))
	ipco.WriteString("ipco")
	ipco.Write(ipcoPayload.Bytes())

	var iprp bytes.Buffer
	_ = binary.Write(&iprp, binary.BigEndian, uint32(8+ipco.Len()))
	iprp.WriteString("iprp")
	iprp.Write(ipco.Bytes())

	var meta bytes.Buffer
	_ = binary.Write(&meta, binary.BigEndian, uint32(12+iprp.Len()))
	meta.WriteString("meta")
	_ = binary.Write(&meta, binary.BigEndian, uint32(0))
	meta.Write(iprp.Bytes())

	out := make([]byte, 0, len(ftyp)+meta.Len())
	out = append(out, ftyp...)
	out = append(out, meta.Bytes()...)
	return out
}

func TestUTF8StreamAndAVIFISPESecurity(t *testing.T) {
	t.Run("ValidateSafeUTF8TextStream handles 1-2 byte partial UTF-8 chunks and split BOM", func(t *testing.T) {
		// Split UTF-8 BOM (EF BB BF) + split 3-byte € (E2 82 AC) + split 4-byte emoji 😀 (F0 9F 98 80).
		validChunked := &chunkedSliceReader{
			chunks: [][]byte{
				{0xEF},
				{0xBB},
				{0xBF, 'h', 'i', ' '},
				{0xE2, 0x82},
				{0xAC},
				{0xF0},
				{0x9F},
				{0x98},
				{0x80, '\n'},
			},
		}
		if err := media.ValidateSafeUTF8TextStream(validChunked); err != nil {
			t.Fatalf("expected valid chunked UTF-8 with split BOM to pass, got %v", err)
		}

		// Truncated BOM followed by EOF MUST be rejected.
		truncBOM := &chunkedSliceReader{chunks: [][]byte{{0xEF}, {0xBB}}}
		if err := media.ValidateSafeUTF8TextStream(truncBOM); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected truncated BOM rejected, got %v", err)
		}

		// Invalid byte after 0xEF MUST be rejected.
		badBOM := &chunkedSliceReader{chunks: [][]byte{{0xEF}, {'a'}}}
		if err := media.ValidateSafeUTF8TextStream(badBOM); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected invalid UTF-8 after 0xEF rejected, got %v", err)
		}
	})

	t.Run("AVIF ispe rejects zero dimensions and inspects all ispe boxes after thumbnails", func(t *testing.T) {
		for _, z := range [][2]uint32{{0, 720}, {1280, 0}, {0, 0}} {
			if _, err := media.Sniff(makeAVIFWithISPE(z[0], z[1]), "image/avif"); !errors.Is(err, media.ErrUnsupportedMediaType) {
				t.Fatalf("expected zero-dimension AVIF %dx%d rejected, got %v", z[0], z[1], err)
			}
		}

		// Small thumbnail ispe followed by bomb ispe MUST be rejected!
		thumbThenBomb := makeAVIFWithMultipleISPE([][2]uint32{{120, 90}, {40000, 40000}})
		if _, err := media.Sniff(thumbThenBomb, "image/avif"); !errors.Is(err, media.ErrUnsupportedMediaType) {
			t.Fatalf("expected thumbnail-before-bomb AVIF rejected, got %v", err)
		}

		// Small thumbnail ispe followed by valid primary ispe returns primary dimensions.
		thumbThenPrimary := makeAVIFWithMultipleISPE([][2]uint32{{120, 90}, {1920, 1080}})
		res, err := media.Sniff(thumbThenPrimary, "image/avif")
		if err != nil || res.Width != 1920 || res.Height != 1080 {
			t.Fatalf("expected thumbnail-before-primary AVIF to yield 1920x1080, got res=%+v err=%v", res, err)
		}
	})
}
