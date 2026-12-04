package media

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzSniffAndValidateKey(f *testing.F) {
	// Minimal PNG, JPEG, GIF, WebP, SVG, and malicious key seeds.
	f.Add([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0}, "image/png", "site-1/2026/12/photo.png")
	f.Add([]byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}, "image/jpeg", "../etc/passwd")
	f.Add([]byte("GIF89a\x01\x00\x01\x00\x80\x00\x00"), "image/gif", "site-1/a\\b.gif")
	f.Add([]byte("RIFF\x1a\x00\x00\x00WEBPVP8 "), "image/webp", "/leading/slash.webp")
	f.Add([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "image/svg+xml", "site-1/bad\x00.svg")
	f.Add([]byte("%PDF-1.7\n"), "application/pdf", "_staging/site-1/doc.pdf")

	f.Fuzz(func(t *testing.T, data []byte, declaredCT, key string) {
		if len(data) > 64<<10 || len(declaredCT) > 256 || len(key) > 1024 {
			return
		}
		if res, err := Sniff(data, declaredCT); err == nil {
			if res == nil || res.MIMEType == "" {
				t.Fatalf("Sniff returned nil or empty MIMEType without error: %+v", res)
			}
			if res.Width < 0 || res.Height < 0 || res.Width > MaxImageDimension || res.Height > MaxImageDimension || int64(res.Width)*int64(res.Height) > MaxImagePixels {
				t.Fatalf("Sniff returned out-of-bounds dimensions: %dx%d", res.Width, res.Height)
			}
		}
		_, _ = SniffJPEGStream(bytes.NewReader(data), declaredCT)

		if err := ValidateStorageKey(key); err == nil {
			if key == "" || strings.HasPrefix(key, "/") || strings.ContainsRune(key, '\\') || strings.ContainsRune(key, '\x00') {
				t.Fatalf("ValidateStorageKey accepted unsafe key %q", key)
			}
			for _, seg := range strings.Split(key, "/") {
				if seg == "" || seg == "." || seg == ".." {
					t.Fatalf("ValidateStorageKey accepted traversal/empty segment in %q", key)
				}
				for i := 0; i < len(seg); i++ {
					if seg[i] < 0x20 || seg[i] == 0x7f {
						t.Fatalf("ValidateStorageKey accepted control char 0x%02x in %q", seg[i], key)
					}
				}
			}
		}
		_ = ValidateSiteStorageKey("site-1", key, true)
		_ = ValidateSiteQuarantineKey("site-1", key)
	})
}
