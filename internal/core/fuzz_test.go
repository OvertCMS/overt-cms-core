package core

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzValidateRedirectPath(f *testing.F) {
	seeds := []string{
		"/",
		"/blog/hello-world",
		"/blog/hello-world/",
		"//evil.com/phish",
		"/\\evil.com",
		"https://evil.com/path",
		"/path\r\nSet-Cookie: a=b",
		"/path\x00null",
		"/has space",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		p, issue := validateRedirectPath("toPath", "Target Path", raw)
		if issue != nil {
			return
		}
		if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
			t.Fatalf("validateRedirectPath accepted non-relative or protocol-relative path %q from %q", p, raw)
		}
		if strings.ContainsAny(p, " \t\\") {
			t.Fatalf("validateRedirectPath accepted whitespace or backslash in %q from %q", p, raw)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < 0x20 || p[i] == 0x7f {
				t.Fatalf("validateRedirectPath accepted control char 0x%02x in %q from %q", p[i], p, raw)
			}
		}
		parsed, err := url.Parse(p)
		if err != nil || parsed.Scheme != "" || parsed.Host != "" {
			t.Fatalf("validateRedirectPath accepted path with scheme/host: parsed=%+v err=%v from %q", parsed, err, raw)
		}
	})
}
