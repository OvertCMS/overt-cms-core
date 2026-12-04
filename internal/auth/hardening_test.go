package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/golang-jwt/jwt/v5"
)

func TestJWTHardeningRFC7519AndRFC8725(t *testing.T) {
	primaryKey := []byte("0123456789abcdef0123456789abcdef")
	previousKey := []byte("fedcba9876543210fedcba9876543210")
	thirdKey := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	shortKey16 := []byte("0123456789abcdef")
	shortKey31 := []byte("0123456789abcdef0123456789abcde")

	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("minimum 32-byte key enforced in Sign and Parse", func(t *testing.T) {
		if MinSecretKeyBytes != 32 {
			t.Fatalf("expected MinSecretKeyBytes=32, got %d", MinSecretKeyBytes)
		}
		validAccess, err := SignAccessToken(AccessClaims{
			Sub:       "u1",
			OrgID:     "org1",
			Role:      RoleAdmin,
			SessionID: "s1",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(15 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignAccessToken with 32B key: %v", err)
		}
		validMFA, err := SignMFAChallengeToken(MFAChallengeClaims{
			Sub:       "u1",
			OrgID:     "org1",
			Methods:   []string{"totp"},
			JTI:       "jti-1",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignMFAChallengeToken with 32B key: %v", err)
		}

		for _, weak := range [][]byte{nil, {}, shortKey16, shortKey31} {
			if _, err := SignAccessToken(AccessClaims{Sub: "u1", SessionID: "s1", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}, weak); err == nil {
				t.Fatalf("expected SignAccessToken to reject %d-byte key", len(weak))
			}
			if _, err := ParseAccessToken(validAccess, weak, now); err == nil {
				t.Fatalf("expected ParseAccessToken to reject %d-byte key", len(weak))
			}
			if _, err := SignMFAChallengeToken(MFAChallengeClaims{Sub: "u1", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}, weak); err == nil {
				t.Fatalf("expected SignMFAChallengeToken to reject %d-byte key", len(weak))
			}
			if _, err := ParseMFAChallengeToken(validMFA, weak, now); err == nil {
				t.Fatalf("expected ParseMFAChallengeToken to reject %d-byte key", len(weak))
			}
		}
		if _, err := ParseAccessTokenWithKeys(validAccess, primaryKey, shortKey16, now); err == nil {
			t.Fatal("expected ParseAccessTokenWithKeys to reject weak previousKey")
		}
		if _, err := ParseMFAChallengeTokenWithKeys(validMFA, primaryKey, shortKey16, now); err == nil {
			t.Fatal("expected ParseMFAChallengeTokenWithKeys to reject weak previousKey")
		}
	})

	t.Run("header typ, kid, iss, aud, and default nbf claims", func(t *testing.T) {
		tok, err := SignAccessToken(AccessClaims{
			Sub:       "user-42",
			OrgID:     "org-9",
			Role:      RoleOwner,
			SessionID: "sess-7",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(10 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignAccessToken: %v", err)
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("expected 3 JWT segments, got %d", len(parts))
		}
		hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatalf("decode header: %v", err)
		}
		var hdr map[string]any
		if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
			t.Fatalf("unmarshal header: %v", err)
		}
		if hdr["alg"] != "HS256" || hdr["typ"] != "at+jwt" {
			t.Fatalf("unexpected access JWT header: %+v", hdr)
		}
		kid, _ := hdr["kid"].(string)
		if !strings.HasPrefix(kid, "v1-") || len(kid) != 3+16 {
			t.Fatalf("unexpected kid format: %q", kid)
		}

		payRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(payRaw, &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		if payload["iss"] != "overtcms" {
			t.Fatalf("expected iss=overtcms, got %v", payload["iss"])
		}
		if int64(payload["nbf"].(float64)) != now.Unix() {
			t.Fatalf("expected nbf to default to iat=%d, got %v", now.Unix(), payload["nbf"])
		}

		mfaTok, err := SignMFAChallengeToken(MFAChallengeClaims{
			Sub:       "user-42",
			OrgID:     "org-9",
			Methods:   []string{"webauthn"},
			JTI:       "jti-99",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignMFAChallengeToken: %v", err)
		}
		mfaHdrRaw, _ := base64.RawURLEncoding.DecodeString(strings.Split(mfaTok, ".")[0])
		var mfaHdr map[string]any
		_ = json.Unmarshal(mfaHdrRaw, &mfaHdr)
		if mfaHdr["typ"] != "mfa+jwt" {
			t.Fatalf("expected MFA typ=mfa+jwt, got %v", mfaHdr["typ"])
		}
	})

	t.Run("rejects wrong typ, crit header, wrong iss/aud, and alg confusion", func(t *testing.T) {
		derivedAccess := deriveTokenSigningKey(primaryKey, tokenUseAccess)
		validKID := deriveTokenKeyID(derivedAccess)

		makeForged := func(headerOverrides map[string]any, iss, aud string) string {
			wire := accessJWTClaims{
				OrgID:     "org-1",
				Role:      RoleAdmin,
				SessionID: "sess-1",
				TokenUse:  tokenUseAccess,
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    iss,
					Subject:   "user-1",
					Audience:  jwt.ClaimStrings{aud},
					IssuedAt:  jwt.NewNumericDate(now),
					NotBefore: jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
				},
			}
			tok := jwt.NewWithClaims(jwt.SigningMethodHS256, wire)
			tok.Header["typ"] = jwtTypAccess
			tok.Header["kid"] = validKID
			for k, v := range headerOverrides {
				if v == nil {
					delete(tok.Header, k)
				} else {
					tok.Header[k] = v
				}
			}
			s, err := tok.SignedString(derivedAccess)
			if err != nil {
				t.Fatalf("sign forged token: %v", err)
			}
			return s
		}

		cases := []struct {
			name string
			tok  string
		}{
			{"generic typ=JWT", makeForged(map[string]any{"typ": "JWT"}, jwtIssuer, jwtAudienceAdmin)},
			{"cross-type typ=mfa+jwt", makeForged(map[string]any{"typ": jwtTypMFA}, jwtIssuer, jwtAudienceAdmin)},
			{"unknown crit header", makeForged(map[string]any{"crit": []string{"exp"}}, jwtIssuer, jwtAudienceAdmin)},
			{"missing kid", makeForged(map[string]any{"kid": nil}, jwtIssuer, jwtAudienceAdmin)},
			{"wrong issuer", makeForged(nil, "evil-issuer", jwtAudienceAdmin)},
			{"wrong audience", makeForged(nil, jwtIssuer, jwtAudienceMFA)},
		}

		for _, tc := range cases {
			if _, err := ParseAccessToken(tc.tok, primaryKey, now); err == nil {
				t.Errorf("%s: expected ParseAccessToken to reject forged token", tc.name)
			}
		}

		// alg=none unsigned token rejected
		noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, accessJWTClaims{
			OrgID:     "org-1",
			Role:      RoleOwner,
			SessionID: "sess-1",
			TokenUse:  tokenUseAccess,
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    jwtIssuer,
				Subject:   "user-1",
				Audience:  jwt.ClaimStrings{jwtAudienceAdmin},
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			},
		})
		noneTok.Header["typ"] = jwtTypAccess
		noneTok.Header["kid"] = validKID
		noneSigned, err := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
		if err != nil {
			t.Fatalf("sign none token: %v", err)
		}
		if _, err := ParseAccessToken(noneSigned, primaryKey, now); err == nil {
			t.Fatal("expected alg=none token to be rejected")
		}
	})

	t.Run("bounded 30s clock skew on nbf/iat with strict exp<=now rejection", func(t *testing.T) {
		// nbf & iat 15s in future -> accepted (within 30s leeway)
		skewOK, err := SignAccessToken(AccessClaims{
			Sub:       "u1",
			OrgID:     "o1",
			Role:      RoleEditor,
			SessionID: "s1",
			IssuedAt:  now.Add(15 * time.Second).Unix(),
			NotBefore: now.Add(15 * time.Second).Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignAccessToken skewOK: %v", err)
		}
		if _, err := ParseAccessToken(skewOK, primaryKey, now); err != nil {
			t.Fatalf("expected +15s nbf/iat skew within 30s leeway to pass, got %v", err)
		}

		// nbf 45s in future -> rejected (beyond 30s leeway)
		nbfTooFar, err := SignAccessToken(AccessClaims{
			Sub:       "u1",
			OrgID:     "o1",
			Role:      RoleEditor,
			SessionID: "s1",
			IssuedAt:  now.Unix(),
			NotBefore: now.Add(45 * time.Second).Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignAccessToken nbfTooFar: %v", err)
		}
		if _, err := ParseAccessToken(nbfTooFar, primaryKey, now); err == nil {
			t.Fatal("expected +45s future nbf beyond 30s leeway to be rejected")
		}

		// exp == now MUST be strictly rejected (no leeway on expiration)
		exactExp, err := SignAccessToken(AccessClaims{
			Sub:       "u1",
			OrgID:     "o1",
			Role:      RoleEditor,
			SessionID: "s1",
			IssuedAt:  now.Add(-5 * time.Minute).Unix(),
			ExpiresAt: now.Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignAccessToken exactExp: %v", err)
		}
		if _, err := ParseAccessToken(exactExp, primaryKey, now); err == nil {
			t.Fatal("expected exp == now to be strictly rejected")
		}
	})

	t.Run("zero-downtime key rotation via Parse*WithKeys", func(t *testing.T) {
		oldAccess, err := SignAccessToken(AccessClaims{
			Sub:       "u-old",
			OrgID:     "o1",
			Role:      RoleEditor,
			SessionID: "s-old",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(10 * time.Minute).Unix(),
		}, previousKey)
		if err != nil {
			t.Fatalf("SignAccessToken old: %v", err)
		}
		newAccess, err := SignAccessToken(AccessClaims{
			Sub:       "u-new",
			OrgID:     "o1",
			Role:      RoleAdmin,
			SessionID: "s-new",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(10 * time.Minute).Unix(),
		}, primaryKey)
		if err != nil {
			t.Fatalf("SignAccessToken new: %v", err)
		}
		thirdAccess, err := SignAccessToken(AccessClaims{
			Sub:       "u-third",
			OrgID:     "o1",
			Role:      RoleOwner,
			SessionID: "s-third",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(10 * time.Minute).Unix(),
		}, thirdKey)
		if err != nil {
			t.Fatalf("SignAccessToken third: %v", err)
		}

		// Both old and new tokens validate during rotation window
		gotOld, err := ParseAccessTokenWithKeys(oldAccess, primaryKey, previousKey, now)
		if err != nil || gotOld.Sub != "u-old" {
			t.Fatalf("expected previousKey access token to validate, got %+v err=%v", gotOld, err)
		}
		gotNew, err := ParseAccessTokenWithKeys(newAccess, primaryKey, previousKey, now)
		if err != nil || gotNew.Sub != "u-new" {
			t.Fatalf("expected primaryKey access token to validate, got %+v err=%v", gotNew, err)
		}
		// Unknown key rejected
		if _, err := ParseAccessTokenWithKeys(thirdAccess, primaryKey, previousKey, now); err == nil {
			t.Fatal("expected thirdKey access token to be rejected")
		}
		// Once previousKey is retired (nil), oldAccess is rejected
		if _, err := ParseAccessTokenWithKeys(oldAccess, primaryKey, nil, now); err == nil {
			t.Fatal("expected oldAccess rejected once previousKey is retired")
		}

		// Same rotation check for MFA challenge tokens
		oldMFA, err := SignMFAChallengeToken(MFAChallengeClaims{
			Sub:       "u-mfa",
			OrgID:     "o1",
			Methods:   []string{"totp"},
			JTI:       "jti-rot",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, previousKey)
		if err != nil {
			t.Fatalf("SignMFAChallengeToken old: %v", err)
		}
		gotMFA, err := ParseMFAChallengeTokenWithKeys(oldMFA, primaryKey, previousKey, now)
		if err != nil || gotMFA.JTI != "jti-rot" {
			t.Fatalf("expected previousKey MFA token to validate, got %+v err=%v", gotMFA, err)
		}
		if _, err := ParseMFAChallengeTokenWithKeys(oldMFA, primaryKey, nil, now); err == nil {
			t.Fatal("expected oldMFA rejected once previousKey is retired")
		}
	})
}

func makeRawAuthData(rpID string, flags byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	ad := make([]byte, 37)
	copy(ad[:32], rpHash[:])
	ad[32] = flags
	binary.BigEndian.PutUint32(ad[33:37], signCount)
	return ad
}

func makeMultiAlgRegAuthData(t *testing.T, rpID string, flags byte, signCount uint32, credID []byte, coseKey []byte) []byte {
	t.Helper()
	base := makeRawAuthData(rpID, flags, signCount)
	out := make([]byte, 0, len(base)+16+2+len(credID)+len(coseKey))
	out = append(out, base...)
	out = append(out, make([]byte, 16)...)
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(credID)))
	out = append(out, lenBuf...)
	out = append(out, credID...)
	out = append(out, coseKey...)
	return out
}

func TestWebAuthnMultiAlgorithmRegistrationAssertionAndCloneDetection(t *testing.T) {
	rpID := "cms.example.com"
	origin := "https://cms.example.com"

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-384: %v", err)
	}
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-521: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen RSA-2048: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen Ed25519: %v", err)
	}

	cases := []struct {
		name string
		alg  webauthncose.COSEAlgorithmIdentifier
		pub  crypto.PublicKey
		sign func(signedPayload []byte) ([]byte, error)
	}{
		{
			name: "ES256 (P-256)",
			alg:  webauthncose.AlgES256,
			pub:  &p256Key.PublicKey,
			sign: func(p []byte) ([]byte, error) {
				d := sha256.Sum256(p)
				return ecdsa.SignASN1(rand.Reader, p256Key, d[:])
			},
		},
		{
			name: "ES384 (P-384)",
			alg:  webauthncose.AlgES384,
			pub:  &p384Key.PublicKey,
			sign: func(p []byte) ([]byte, error) {
				d := sha512.Sum384(p)
				return ecdsa.SignASN1(rand.Reader, p384Key, d[:])
			},
		},
		{
			name: "ES512 (P-521)",
			alg:  webauthncose.AlgES512,
			pub:  &p521Key.PublicKey,
			sign: func(p []byte) ([]byte, error) {
				d := sha512.Sum512(p)
				return ecdsa.SignASN1(rand.Reader, p521Key, d[:])
			},
		},
		{
			name: "RS256 (Windows Hello TPM)",
			alg:  webauthncose.AlgRS256,
			pub:  &rsaKey.PublicKey,
			sign: func(p []byte) ([]byte, error) {
				d := sha256.Sum256(p)
				return rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
			},
		},
		{
			name: "PS256 (RSA-PSS)",
			alg:  webauthncose.AlgPS256,
			pub:  &rsaKey.PublicKey,
			sign: func(p []byte) ([]byte, error) {
				d := sha256.Sum256(p)
				return rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, d[:], &rsa.PSSOptions{
					SaltLength: rsa.PSSSaltLengthEqualsHash,
					Hash:       crypto.SHA256,
				})
			},
		},
		{
			name: "EdDSA (Ed25519)",
			alg:  webauthncose.AlgEdDSA,
			pub:  edPub,
			sign: func(p []byte) ([]byte, error) {
				return ed25519.Sign(edPriv, p), nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coseKey, err := MarshalCOSEPublicKey(tc.pub, tc.alg)
			if err != nil {
				t.Fatalf("MarshalCOSEPublicKey: %v", err)
			}
			spki, err := x509.MarshalPKIXPublicKey(tc.pub)
			if err != nil {
				t.Fatalf("MarshalPKIXPublicKey: %v", err)
			}

			regChallenge, err := GenerateChallenge()
			if err != nil {
				t.Fatalf("GenerateChallenge: %v", err)
			}
			regClientData, _ := json.Marshal(WebAuthnClientData{
				Type:      "webauthn.create",
				Challenge: regChallenge,
				Origin:    origin,
			})
			rawCredID := []byte("cred-" + tc.name)
			regAuthData := makeMultiAlgRegAuthData(t, rpID, 0x41, 10, rawCredID, coseKey)

			cred, err := VerifyWebAuthnRegistration(WebAuthnRegistrationInput{
				ExpectedChallenge: regChallenge,
				ExpectedOrigin:    origin,
				ExpectedRPID:      rpID,
				CredentialID:      base64.RawURLEncoding.EncodeToString(rawCredID),
				ClientDataJSON:    regClientData,
				AuthenticatorData: regAuthData,
				PublicKeySPKI:     spki,
			})
			if err != nil {
				t.Fatalf("VerifyWebAuthnRegistration: %v", err)
			}
			if cred.SignCount != 10 {
				t.Fatalf("expected signCount 10, got %d", cred.SignCount)
			}

			// Valid assertion with signCount = 11
			assertChallenge, _ := GenerateChallenge()
			assertClientData, _ := json.Marshal(WebAuthnClientData{
				Type:      "webauthn.get",
				Challenge: assertChallenge,
				Origin:    origin,
			})
			assertAuthData := makeRawAuthData(rpID, 0x05, 11)
			cdHash := sha256.Sum256(assertClientData)
			signedPayload := append(append([]byte{}, assertAuthData...), cdHash[:]...)
			sig, err := tc.sign(signedPayload)
			if err != nil {
				t.Fatalf("sign assertion: %v", err)
			}

			nextCount, err := VerifyWebAuthnAssertion(WebAuthnAssertionInput{
				ExpectedChallenge:       assertChallenge,
				ExpectedOrigin:          origin,
				ExpectedRPID:            rpID,
				StoredPublicKeySPKI:     cred.PublicKeySPKI,
				StoredSignCount:         cred.SignCount,
				ClientDataJSON:          assertClientData,
				AuthenticatorData:       assertAuthData,
				Signature:               sig,
				RequireUserVerification: true,
			})
			if err != nil || nextCount != 11 {
				t.Fatalf("VerifyWebAuthnAssertion: count=%d err=%v", nextCount, err)
			}

			// Tampered signature rejected
			badSig := append([]byte{}, sig...)
			badSig[len(badSig)-1] ^= 0xff
			if _, err := VerifyWebAuthnAssertion(WebAuthnAssertionInput{
				ExpectedChallenge:   assertChallenge,
				ExpectedOrigin:      origin,
				ExpectedRPID:        rpID,
				StoredPublicKeySPKI: cred.PublicKeySPKI,
				StoredSignCount:     cred.SignCount,
				ClientDataJSON:      assertClientData,
				AuthenticatorData:   assertAuthData,
				Signature:           badSig,
			}); err == nil {
				t.Fatal("expected tampered signature to be rejected")
			}

			// Clone detection: non-monotonic signCount (11 <= 11) MUST return ErrWebAuthnClonedCredential
			_, err = VerifyWebAuthnAssertion(WebAuthnAssertionInput{
				ExpectedChallenge:   assertChallenge,
				ExpectedOrigin:      origin,
				ExpectedRPID:        rpID,
				StoredPublicKeySPKI: cred.PublicKeySPKI,
				StoredSignCount:     nextCount,
				ClientDataJSON:      assertClientData,
				AuthenticatorData:   assertAuthData,
				Signature:           sig,
			})
			if !errors.Is(err, ErrWebAuthnClonedCredential) {
				t.Fatalf("expected ErrWebAuthnClonedCredential, got %v", err)
			}
		})
	}

	t.Run("rejects weak 1024-bit RSA and unsupported RS1 COSE keys", func(t *testing.T) {
		weakRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
		weakSPKI, _ := x509.MarshalPKIXPublicKey(&weakRSA.PublicKey)
		weakCOSE, err := webauthncbor.Marshal(webauthncose.RSAPublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{
				KeyType:   int64(webauthncose.RSAKey),
				Algorithm: int64(webauthncose.AlgRS256),
			},
			Modulus:  weakRSA.N.Bytes(),
			Exponent: []byte{0x01, 0x00, 0x01},
		})
		if err != nil {
			t.Fatalf("marshal weak COSE: %v", err)
		}
		ch, _ := GenerateChallenge()
		cd, _ := json.Marshal(WebAuthnClientData{Type: "webauthn.create", Challenge: ch, Origin: origin})
		adWeak := makeMultiAlgRegAuthData(t, rpID, 0x41, 1, []byte("weak-rsa"), weakCOSE)
		if _, err := VerifyWebAuthnRegistration(WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "weak-rsa", ClientDataJSON: cd, AuthenticatorData: adWeak, PublicKeySPKI: weakSPKI,
		}); err == nil {
			t.Fatal("expected 1024-bit RSA WebAuthn key to be rejected")
		}

		// Unsupported AlgRS1 (-65535) rejected
		rs1COSE, _ := webauthncbor.Marshal(webauthncose.RSAPublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{
				KeyType:   int64(webauthncose.RSAKey),
				Algorithm: int64(webauthncose.AlgRS1),
			},
			Modulus:  rsaKey.N.Bytes(),
			Exponent: []byte{0x01, 0x00, 0x01},
		})
		rsaSPKI, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
		adRS1 := makeMultiAlgRegAuthData(t, rpID, 0x41, 1, []byte("rs1-key"), rs1COSE)
		if _, err := VerifyWebAuthnRegistration(WebAuthnRegistrationInput{
			ExpectedChallenge: ch, ExpectedOrigin: origin, ExpectedRPID: rpID,
			CredentialID: "rs1-key", ClientDataJSON: cd, AuthenticatorData: adRS1, PublicKeySPKI: rsaSPKI,
		}); err == nil {
			t.Fatal("expected unsupported RS1 COSE algorithm to be rejected")
		}
	})
}

func TestOIDCMultiAlgorithmAndDeterministicExpiry(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen RSA: %v", err)
	}
	ec384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-384: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen Ed25519: %v", err)
	}

	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	var (
		issuerURL string
		nextToken string
	)

	signJOSE := func(alg jose.SignatureAlgorithm, kid string, key any, claims map[string]any) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", kid).WithType("JWT"))
		if err != nil {
			t.Fatalf("jose.NewSigner(%s): %v", alg, err)
		}
		payload, _ := json.Marshal(claims)
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Fatalf("jose.Sign(%s): %v", alg, err)
		}
		compact, err := obj.CompactSerialize()
		if err != nil {
			t.Fatalf("CompactSerialize(%s): %v", alg, err)
		}
		return compact
	}

	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{Key: &rsaKey.PublicKey, KeyID: "ps256-1", Algorithm: string(jose.PS256), Use: "sig"},
			{Key: &ec384Key.PublicKey, KeyID: "es384-1", Algorithm: string(jose.ES384), Use: "sig"},
			{Key: edPub, KeyID: "eddsa-1", Algorithm: string(jose.EdDSA), Use: "sig"},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 issuerURL,
			"authorization_endpoint": issuerURL + "/authorize",
			"token_endpoint":         issuerURL + "/token",
			"jwks_uri":               issuerURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-demo",
			"token_type":   "Bearer",
			"id_token":     nextToken,
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	issuerURL = srv.URL

	curNow := now
	client, err := NewOIDCClient(OIDCConfig{
		Issuer:       issuerURL,
		ClientID:     "multi-alg-client",
		ClientSecret: "secret",
		RedirectURL:  "https://cms.example.com/callback",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return curNow },
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}

	// Verify GenerateState and AuthorizationURL
	state, err := GenerateState()
	if err != nil || len(state) < 32 {
		t.Fatalf("GenerateState: state=%q err=%v", state, err)
	}
	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	authURL, err := client.AuthorizationURL(context.Background(), state, "nonce-multi", challenge)
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	if !strings.Contains(authURL, "state="+state) || !strings.Contains(authURL, "code_challenge_method=S256") {
		t.Fatalf("unexpected AuthorizationURL: %q", authURL)
	}

	baseClaims := map[string]any{
		"iss":            issuerURL,
		"sub":            "multi-alg-user",
		"aud":            "multi-alg-client",
		"exp":            now.Add(5 * time.Minute).Unix(),
		"iat":            now.Unix(),
		"nonce":          "nonce-multi",
		"email":          "multi@example.com",
		"email_verified": true,
		"name":           "Multi Alg",
	}

	for _, tc := range []struct {
		name string
		alg  jose.SignatureAlgorithm
		kid  string
		key  any
	}{
		{"PS256", jose.PS256, "ps256-1", rsaKey},
		{"ES384", jose.ES384, "es384-1", ec384Key},
		{"EdDSA", jose.EdDSA, "eddsa-1", edPriv},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nextToken = signJOSE(tc.alg, tc.kid, tc.key, baseClaims)
			ident, err := client.ExchangeAndVerify(context.Background(), "code-"+tc.name, verifier, "nonce-multi")
			if err != nil {
				t.Fatalf("ExchangeAndVerify(%s): %v", tc.name, err)
			}
			if ident.Subject != "multi-alg-user" || ident.Email != "multi@example.com" || !ident.EmailVerified {
				t.Fatalf("unexpected identity for %s: %+v", tc.name, ident)
			}
		})
	}

	// Deterministic expiration with injected Now: advancing clock to exact exp rejects token
	nextToken = signJOSE(jose.EdDSA, "eddsa-1", edPriv, baseClaims)
	curNow = now.Add(5 * time.Minute)
	if _, err := client.ExchangeAndVerify(context.Background(), "code-exp", verifier, "nonce-multi"); err == nil {
		t.Fatal("expected ID token with exp == now to be rejected via injected Now clock")
	}
}
