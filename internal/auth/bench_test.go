package auth

import (
	"testing"
	"time"
)

func BenchmarkParseAccessToken(b *testing.B) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	tok, err := SignAccessToken(AccessClaims{
		Sub:       "usr_01JXYZ",
		OrgID:     "org_01JXYZ",
		Role:      RoleEditor,
		SessionID: "ses_01JXYZ",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(15 * time.Minute).Unix(),
	}, secret)
	if err != nil {
		b.Fatalf("SignAccessToken: %v", err)
	}

	b.ReportAllocs()
	var claims *AccessClaims
	for b.Loop() {
		claims, err = ParseAccessToken(tok, secret, now)
		if err != nil {
			b.Fatalf("ParseAccessToken: %v", err)
		}
	}
	_ = claims
}

func BenchmarkAuthorizer_Authorize(b *testing.B) {
	az := NewAuthorizer()
	sub := Subject{
		Kind:             SubjectKindUser,
		ID:               "usr_writer_1",
		Role:             RoleWriter,
		AllowedPostTypes: []string{"articles", "changelog", "guides"},
	}
	res := Resource{
		PostType: "articles",
		OwnerID:  "usr_writer_1",
	}

	b.ReportAllocs()
	var dec Decision
	for b.Loop() {
		dec = az.Authorize(sub, ActionEntryEdit, res)
	}
	_ = dec
}
