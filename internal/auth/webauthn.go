package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	minWebAuthnRSABits = 2048
	maxWebAuthnRSABits = 8192
)

var (
	// ErrWebAuthnClonedCredential is returned when an assertion signCount is not strictly
	// monotonic (> storedSignCount) while sign counters are active.
	ErrWebAuthnClonedCredential = errors.New("auth: webauthn signCount did not advance (possible cloned authenticator)")
)

// WebAuthnClientData models the W3C WebAuthn Level 2 CollectedClientData JSON object.
type WebAuthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin,omitempty"`
}

// WebAuthnRegistrationInput holds inputs required to verify a WebAuthn credential registration
// supporting ES256 (-7), ES384 (-35), ES512 (-36), RS256 (-257), PS256 (-37), and EdDSA/Ed25519 (-8).
type WebAuthnRegistrationInput struct {
	ExpectedChallenge string
	ExpectedOrigin    string
	ExpectedRPID      string
	CredentialID      string
	ClientDataJSON    []byte
	AuthenticatorData []byte
	PublicKeySPKI     []byte // DER-encoded PKIX SubjectPublicKeyInfo (ECDSA P-256/384/521, RSA, Ed25519)
}

// WebAuthnRegisteredCredential is the verified credential record ready for persistence.
type WebAuthnRegisteredCredential struct {
	CredentialID  string
	PublicKeySPKI string // Standard base64-encoded PKIX DER
	SignCount     uint32
}

// WebAuthnAssertionInput holds inputs required to verify a WebAuthn authentication assertion
// across ES256, ES384, ES512, RS256, PS256, and EdDSA/Ed25519 credentials.
type WebAuthnAssertionInput struct {
	ExpectedChallenge       string
	ExpectedOrigin          string
	ExpectedRPID            string
	StoredPublicKeySPKI     string // Standard base64-encoded PKIX DER
	StoredSignCount         uint32
	ClientDataJSON          []byte
	AuthenticatorData       []byte
	Signature               []byte // ASN.1 DER (ECDSA), PKCS#1 v1.5 / PSS (RSA), or raw 64-byte (Ed25519)
	RequireUserVerification bool
}

// coseOKPKey models an RFC 8152 COSE OKP key with explicit CBOR integer key tags
// (including crv = -1, which webauthncose.OKPPublicKeyData omits a cbor tag for).
type coseOKPKey struct {
	_struct   bool   `cbor:",keyasint"` //nolint:unused // fxamacker/cbor keyasint struct tag directive
	KeyType   int64  `cbor:"1,keyasint"`
	Algorithm int64  `cbor:"3,keyasint"`
	Curve     int64  `cbor:"-1,keyasint"`
	XCoord    []byte `cbor:"-2,keyasint"`
}

// GenerateChallenge produces a 32-byte cryptographically random base64url (no padding) WebAuthn challenge.
func GenerateChallenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: generate webauthn challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseWebAuthnClientDataChallenge extracts the challenge string from raw CollectedClientData JSON.
func ParseWebAuthnClientDataChallenge(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("auth: clientDataJSON is empty")
	}
	var cd WebAuthnClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return "", fmt.Errorf("auth: invalid clientDataJSON: %w", err)
	}
	ch := strings.TrimSpace(cd.Challenge)
	if ch == "" {
		return "", errors.New("auth: clientDataJSON missing challenge")
	}
	return ch, nil
}

// DecodeBase64Flexible decodes either base64url (raw/padded) or standard base64 (raw/padded).
func DecodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64 input")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// MarshalCOSEEC2P256PublicKey encodes an ECDSA P-256 public key into canonical CBOR COSE_Key format
// ({1: 2, 3: -7, -1: 1, -2: x(32B), -3: y(32B)}) for WebAuthn attestedCredentialData.
func MarshalCOSEEC2P256PublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("auth: public key must be ECDSA P-256")
	}
	return MarshalCOSEPublicKey(pub, webauthncose.AlgES256)
}

// MarshalCOSEPublicKey encodes a supported WebAuthn public key (ECDSA P-256/384/521, RSA, Ed25519)
// into canonical CTAP2 CBOR COSE_Key format for the specified COSE algorithm identifier.
func MarshalCOSEPublicKey(pub crypto.PublicKey, alg webauthncose.COSEAlgorithmIdentifier) ([]byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return nil, errors.New("auth: invalid ECDSA public key")
		}
		var (
			expectedCurve elliptic.Curve
			coseCurve     webauthncose.COSEEllipticCurve
			coordSize     int
		)
		switch alg {
		case webauthncose.AlgES256:
			expectedCurve, coseCurve, coordSize = elliptic.P256(), webauthncose.P256, 32
		case webauthncose.AlgES384:
			expectedCurve, coseCurve, coordSize = elliptic.P384(), webauthncose.P384, 48
		case webauthncose.AlgES512:
			expectedCurve, coseCurve, coordSize = elliptic.P521(), webauthncose.P521, 66
		default:
			return nil, fmt.Errorf("auth: unsupported EC2 COSE algorithm %d", alg)
		}
		if k.Curve != expectedCurve {
			return nil, fmt.Errorf("auth: ECDSA curve does not match COSE algorithm %d", alg)
		}
		raw, err := k.Bytes()
		if err != nil || len(raw) != 1+2*coordSize || raw[0] != 0x04 {
			return nil, errors.New("auth: ECDSA public key point is not on curve")
		}
		xBytes := append([]byte(nil), raw[1:1+coordSize]...)
		yBytes := append([]byte(nil), raw[1+coordSize:]...)
		return webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{
				KeyType:   int64(webauthncose.EllipticKey),
				Algorithm: int64(alg),
			},
			Curve:  int64(coseCurve),
			XCoord: xBytes,
			YCoord: yBytes,
		})

	case *rsa.PublicKey:
		if err := validateWebAuthnRSAPublicKey(k); err != nil {
			return nil, err
		}
		if alg != webauthncose.AlgRS256 && alg != webauthncose.AlgPS256 {
			return nil, fmt.Errorf("auth: unsupported RSA COSE algorithm %d", alg)
		}
		return webauthncbor.Marshal(webauthncose.RSAPublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{
				KeyType:   int64(webauthncose.RSAKey),
				Algorithm: int64(alg),
			},
			Modulus:  k.N.Bytes(),
			Exponent: big.NewInt(int64(k.E)).Bytes(),
		})

	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("auth: invalid Ed25519 public key length")
		}
		if alg != webauthncose.AlgEdDSA {
			return nil, fmt.Errorf("auth: unsupported OKP COSE algorithm %d", alg)
		}
		return webauthncbor.Marshal(coseOKPKey{
			KeyType:   int64(webauthncose.OctetKey),
			Algorithm: int64(webauthncose.AlgEdDSA),
			Curve:     int64(webauthncose.Ed25519),
			XCoord:    []byte(k),
		})

	default:
		return nil, fmt.Errorf("auth: unsupported WebAuthn public key type %T", pub)
	}
}

// VerifyWebAuthnRegistration verifies a WebAuthn Level 2 credential registration across
// ES256 (-7), ES384 (-35), ES512 (-36), RS256 (-257), PS256 (-37), and EdDSA/Ed25519 (-8),
// including clientDataJSON, authenticatorData (rpIdHash, UP & AT flags, signCount),
// and cryptographic binding between attestedCredentialData (credentialId + COSE key)
// and the submitted CredentialID / PublicKeySPKI.
func VerifyWebAuthnRegistration(in WebAuthnRegistrationInput) (*WebAuthnRegisteredCredential, error) {
	credID := strings.TrimSpace(in.CredentialID)
	if credID == "" {
		return nil, errors.New("auth: webauthn credentialId is required")
	}
	if err := verifyClientData(in.ClientDataJSON, "webauthn.create", in.ExpectedChallenge, in.ExpectedOrigin); err != nil {
		return nil, err
	}
	authData, err := parseAndVerifyAuthenticatorData(in.AuthenticatorData, in.ExpectedRPID, false)
	if err != nil {
		return nil, err
	}
	if !authData.Flags.HasAttestedCredentialData() {
		return nil, errors.New("auth: webauthn Attested Credential Data (AT) flag is not set")
	}
	if len(authData.AttData.CredentialID) == 0 {
		return nil, errors.New("auth: webauthn attested credentialId is empty")
	}
	if !credentialIDMatches(credID, authData.AttData.CredentialID) {
		return nil, errors.New("auth: webauthn credentialId does not match attestedCredentialData")
	}

	attestedPub, err := parseCOSEPublicKey(authData.AttData.CredentialPublicKey)
	if err != nil {
		return nil, err
	}

	submittedPub, err := x509.ParsePKIXPublicKey(in.PublicKeySPKI)
	if err != nil {
		return nil, fmt.Errorf("auth: parse webauthn SPKI public key: %w", err)
	}
	if !publicKeysEqual(submittedPub, attestedPub) {
		return nil, errors.New("auth: webauthn publicKeySpki does not match attested COSE public key")
	}

	canonicalSPKI, err := x509.MarshalPKIXPublicKey(attestedPub)
	if err != nil {
		return nil, fmt.Errorf("auth: marshal webauthn SPKI public key: %w", err)
	}

	return &WebAuthnRegisteredCredential{
		CredentialID:  base64.RawURLEncoding.EncodeToString(authData.AttData.CredentialID),
		PublicKeySPKI: base64.StdEncoding.EncodeToString(canonicalSPKI),
		SignCount:     authData.Counter,
	}, nil
}

// VerifyWebAuthnAssertion verifies a WebAuthn Level 2 assertion across ES256, ES384, ES512,
// RS256, PS256, and EdDSA/Ed25519 credentials, including clientDataJSON, authenticatorData
// (rpIdHash, UP/UV flags, monotonic signCount clone detection), and cryptographic signature
// verification over authenticatorData || sha256(clientDataJSON).
func VerifyWebAuthnAssertion(in WebAuthnAssertionInput) (uint32, error) {
	if err := verifyClientData(in.ClientDataJSON, "webauthn.get", in.ExpectedChallenge, in.ExpectedOrigin); err != nil {
		return 0, err
	}
	authData, err := parseAndVerifyAuthenticatorData(in.AuthenticatorData, in.ExpectedRPID, in.RequireUserVerification)
	if err != nil {
		return 0, err
	}
	newSignCount := authData.Counter

	// W3C WebAuthn Level 2 clone detection: when counters are active (> 0 on either side),
	// signCount MUST strictly increase.
	if (newSignCount > 0 || in.StoredSignCount > 0) && newSignCount <= in.StoredSignCount {
		return 0, ErrWebAuthnClonedCredential
	}

	spkiBytes, err := DecodeBase64Flexible(in.StoredPublicKeySPKI)
	if err != nil {
		return 0, fmt.Errorf("auth: decode stored public key: %w", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spkiBytes)
	if err != nil {
		return 0, fmt.Errorf("auth: parse stored public key: %w", err)
	}

	clientDataHash := sha256.Sum256(in.ClientDataJSON)
	signedPayload := make([]byte, 0, len(in.AuthenticatorData)+len(clientDataHash))
	signedPayload = append(signedPayload, in.AuthenticatorData...)
	signedPayload = append(signedPayload, clientDataHash[:]...)

	if err := verifyAssertionSignature(pubAny, signedPayload, in.Signature); err != nil {
		return 0, err
	}
	return newSignCount, nil
}

// WebAuthnCredentialIDLookupCandidates returns deduplicated candidate credential IDs
// so assertions match credentials stored in canonical base64url or legacy encodings.
func WebAuthnCredentialIDLookupCandidates(submitted string) []string {
	raw := strings.TrimSpace(submitted)
	if raw == "" {
		return nil
	}
	candidates := []string{raw}
	add := func(s string) {
		if s == "" {
			return
		}
		for _, existing := range candidates {
			if existing == s {
				return
			}
		}
		candidates = append(candidates, s)
	}
	if decoded, err := DecodeBase64Flexible(raw); err == nil && len(decoded) > 0 {
		add(base64.RawURLEncoding.EncodeToString(decoded))
	}
	add(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	return candidates
}

func credentialIDMatches(submitted string, attested []byte) bool {
	if len(attested) == 0 || submitted == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(submitted), attested) == 1 {
		return true
	}
	if decoded, err := DecodeBase64Flexible(submitted); err == nil && len(decoded) > 0 {
		if subtle.ConstantTimeCompare(decoded, attested) == 1 {
			return true
		}
	}
	return false
}

func parseAndVerifyAuthenticatorData(raw []byte, expectedRPID string, requireUV bool) (*protocol.AuthenticatorData, error) {
	if len(raw) < 37 {
		return nil, errors.New("auth: authenticatorData shorter than 37 bytes")
	}
	if strings.TrimSpace(expectedRPID) == "" {
		return nil, errors.New("auth: expected RP ID is empty")
	}
	var authData protocol.AuthenticatorData
	if err := authData.Unmarshal(raw); err != nil {
		return nil, fmt.Errorf("auth: invalid authenticatorData: %w", err)
	}
	expectedRPIDHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(authData.RPIDHash, expectedRPIDHash[:]) != 1 {
		return nil, errors.New("auth: webauthn rpIdHash mismatch")
	}
	if !authData.Flags.HasUserPresent() {
		return nil, errors.New("auth: webauthn User Present (UP) flag is not set")
	}
	if requireUV && !authData.Flags.HasUserVerified() {
		return nil, errors.New("auth: webauthn User Verified (UV) flag is not set")
	}
	return &authData, nil
}

// parseCOSEPublicKey parses and strictly validates a COSE_Key CBOR map using webauthncose
// and webauthncbor for ES256 (-7), ES384 (-35), ES512 (-36), RS256 (-257), PS256 (-37), and EdDSA (-8).
func parseCOSEPublicKey(raw []byte) (crypto.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("auth: empty COSE public key")
	}
	// Validate CBOR syntax explicitly because webauthncose.ParsePublicKey ignores unmarshal errors.
	var hdr webauthncose.PublicKeyData
	if err := webauthncbor.Unmarshal(raw, &hdr); err != nil {
		return nil, fmt.Errorf("auth: invalid COSE CBOR key: %w", err)
	}
	parsed, err := webauthncose.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("auth: unsupported COSE public key: %w", err)
	}

	switch k := parsed.(type) {
	case webauthncose.EC2PublicKeyData:
		if webauthncose.COSEKeyType(k.KeyType) != webauthncose.EllipticKey {
			return nil, errors.New("auth: invalid COSE EC2 key type")
		}
		var (
			curve       elliptic.Curve
			expectedCrv webauthncose.COSEEllipticCurve
			coordLen    int
		)
		switch webauthncose.COSEAlgorithmIdentifier(k.Algorithm) {
		case webauthncose.AlgES256:
			curve, expectedCrv, coordLen = elliptic.P256(), webauthncose.P256, 32
		case webauthncose.AlgES384:
			curve, expectedCrv, coordLen = elliptic.P384(), webauthncose.P384, 48
		case webauthncose.AlgES512:
			curve, expectedCrv, coordLen = elliptic.P521(), webauthncose.P521, 66
		default:
			return nil, fmt.Errorf("auth: unsupported COSE EC2 algorithm %d", k.Algorithm)
		}
		if webauthncose.COSEEllipticCurve(k.Curve) != expectedCrv {
			return nil, fmt.Errorf("auth: COSE EC2 curve %d does not match algorithm %d", k.Curve, k.Algorithm)
		}
		if len(k.XCoord) != coordLen || len(k.YCoord) != coordLen {
			return nil, fmt.Errorf("auth: COSE EC2 coordinates must be %d bytes each", coordLen)
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1:], k.XCoord)
		copy(uncompressed[1+coordLen:], k.YCoord)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, errors.New("auth: COSE EC2 public key point is not on curve")
		}
		return pub, nil

	case webauthncose.RSAPublicKeyData:
		if webauthncose.COSEKeyType(k.KeyType) != webauthncose.RSAKey {
			return nil, errors.New("auth: invalid COSE RSA key type")
		}
		alg := webauthncose.COSEAlgorithmIdentifier(k.Algorithm)
		if alg != webauthncose.AlgRS256 && alg != webauthncose.AlgPS256 {
			return nil, fmt.Errorf("auth: unsupported COSE RSA algorithm %d", k.Algorithm)
		}
		if len(k.Modulus) == 0 || len(k.Exponent) == 0 {
			return nil, errors.New("auth: COSE RSA key missing modulus or exponent")
		}
		n := new(big.Int).SetBytes(k.Modulus)
		eBig := new(big.Int).SetBytes(k.Exponent)
		if !eBig.IsInt64() || eBig.Int64() < 65537 || eBig.Int64() > math.MaxInt32 || eBig.Int64()%2 == 0 {
			return nil, errors.New("auth: invalid or weak COSE RSA exponent")
		}
		pub := &rsa.PublicKey{N: n, E: int(eBig.Int64())}
		if err := validateWebAuthnRSAPublicKey(pub); err != nil {
			return nil, err
		}
		return pub, nil

	case webauthncose.OKPPublicKeyData:
		if webauthncose.COSEKeyType(k.KeyType) != webauthncose.OctetKey {
			return nil, errors.New("auth: invalid COSE OKP key type")
		}
		if webauthncose.COSEAlgorithmIdentifier(k.Algorithm) != webauthncose.AlgEdDSA {
			return nil, fmt.Errorf("auth: unsupported COSE OKP algorithm %d", k.Algorithm)
		}
		// Decode OKP curve (-1) explicitly since webauthncose.OKPPublicKeyData lacks a cbor tag for Curve.
		var okp coseOKPKey
		if err := webauthncbor.Unmarshal(raw, &okp); err != nil {
			return nil, fmt.Errorf("auth: decode COSE OKP key: %w", err)
		}
		if webauthncose.COSEEllipticCurve(okp.Curve) != webauthncose.Ed25519 {
			return nil, fmt.Errorf("auth: unsupported COSE OKP curve %d (only Ed25519 supported)", okp.Curve)
		}
		if len(okp.XCoord) != ed25519.PublicKeySize {
			return nil, errors.New("auth: COSE Ed25519 public key must be 32 bytes")
		}
		pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pub, okp.XCoord)
		return pub, nil

	default:
		return nil, errors.New("auth: unsupported COSE public key type")
	}
}

func validateWebAuthnRSAPublicKey(pub *rsa.PublicKey) error {
	if pub == nil || pub.N == nil {
		return errors.New("auth: nil RSA public key")
	}
	bits := pub.N.BitLen()
	if bits < minWebAuthnRSABits || bits > maxWebAuthnRSABits {
		return fmt.Errorf("auth: RSA modulus must be between %d and %d bits", minWebAuthnRSABits, maxWebAuthnRSABits)
	}
	if pub.E < 65537 || pub.E%2 == 0 {
		return errors.New("auth: invalid or weak RSA public exponent")
	}
	return nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := a.(equalKey)
	if !ok {
		return false
	}
	return eq.Equal(b)
}

func verifyAssertionSignature(pub crypto.PublicKey, signedPayload, signature []byte) error {
	if len(signature) == 0 {
		return errors.New("auth: empty webauthn assertion signature")
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		switch k.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(signedPayload)
			digest = sum[:]
		case elliptic.P384():
			sum := sha512.Sum384(signedPayload)
			digest = sum[:]
		case elliptic.P521():
			sum := sha512.Sum512(signedPayload)
			digest = sum[:]
		default:
			return errors.New("auth: unsupported stored ECDSA curve")
		}
		if !ecdsa.VerifyASN1(k, digest, signature) {
			return errors.New("auth: invalid webauthn assertion signature")
		}
		return nil

	case *rsa.PublicKey:
		if err := validateWebAuthnRSAPublicKey(k); err != nil {
			return err
		}
		sum := sha256.Sum256(signedPayload)
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], signature) == nil {
			return nil
		}
		if rsa.VerifyPSS(k, crypto.SHA256, sum[:], signature, nil) == nil {
			return nil
		}
		return errors.New("auth: invalid webauthn RSA assertion signature")

	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return errors.New("auth: invalid stored Ed25519 public key")
		}
		if !ed25519.Verify(k, signedPayload, signature) {
			return errors.New("auth: invalid webauthn Ed25519 assertion signature")
		}
		return nil

	default:
		return fmt.Errorf("auth: unsupported stored webauthn public key type %T", pub)
	}
}

func verifyClientData(raw []byte, expectedType, expectedChallenge, expectedOrigin string) error {
	if len(raw) == 0 {
		return errors.New("auth: clientDataJSON is empty")
	}
	var cd WebAuthnClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("auth: invalid clientDataJSON: %w", err)
	}
	if cd.Type != expectedType {
		return fmt.Errorf("auth: unexpected clientData type %q (want %q)", cd.Type, expectedType)
	}
	if expectedChallenge == "" || subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(expectedChallenge)) != 1 {
		return errors.New("auth: webauthn challenge mismatch")
	}
	if expectedOrigin == "" || cd.Origin != expectedOrigin {
		return fmt.Errorf("auth: webauthn origin mismatch %q (want %q)", cd.Origin, expectedOrigin)
	}
	if cd.CrossOrigin {
		return errors.New("auth: webauthn crossOrigin requests are not allowed")
	}
	return nil
}
