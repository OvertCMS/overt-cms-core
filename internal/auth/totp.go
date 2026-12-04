package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP mandates HMAC-SHA1
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSkewSteps     = 1
)

// TOTPEnrollment holds a newly generated TOTP secret and otpauth provisioning URL.
type TOTPEnrollment struct {
	SecretBase32 string `json:"secret"`
	OTPAuthURL   string `json:"otpauthUrl"`
}

// GenerateTOTPSecret creates a 160-bit random RFC 6238 TOTP secret and otpauth URL.
func GenerateTOTPSecret(issuer, accountEmail string) (TOTPEnrollment, error) {
	if strings.TrimSpace(issuer) == "" {
		issuer = "OvertCMS"
	}
	if strings.TrimSpace(accountEmail) == "" {
		return TOTPEnrollment{}, errors.New("auth: account email must not be empty")
	}

	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return TOTPEnrollment{}, fmt.Errorf("auth: generate totp secret: %w", err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)

	label := url.PathEscape(issuer) + ":" + url.PathEscape(accountEmail)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")

	return TOTPEnrollment{
		SecretBase32: secret,
		OTPAuthURL:   fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode()),
	}, nil
}

// GenerateTOTPCode computes the 6-digit RFC 6238 HMAC-SHA1 TOTP code for a given 30-second time step.
func GenerateTOTPCode(secretBase32 string, step int64) (string, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return "", fmt.Errorf("auth: decode totp base32 secret: %w", err)
	}
	if len(key) == 0 {
		return "", errors.New("auth: empty totp secret")
	}

	if step < 0 {
		return "", errors.New("auth: negative totp time step")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := truncated % 1000000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code at unix timestamp nowUnix with ±1 step clock skew.
// It STRICTLY rejects any matched step <= lastUsedStep to prevent TOTP replay attacks.
func VerifyTOTP(secretBase32, code string, nowUnix, lastUsedStep int64) (int64, bool) {
	cleaned := strings.TrimSpace(code)
	if len(cleaned) != totpDigits {
		return 0, false
	}
	for i := 0; i < len(cleaned); i++ {
		if cleaned[i] < '0' || cleaned[i] > '9' {
			return 0, false
		}
	}

	currentStep := nowUnix / totpPeriodSeconds
	for offset := int64(-totpSkewSteps); offset <= totpSkewSteps; offset++ {
		step := currentStep + offset
		if step < 0 || step <= lastUsedStep {
			continue
		}
		expected, err := GenerateTOTPCode(secretBase32, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(cleaned), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func deriveAES256Key(masterKey []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("overtcms-totp-aes256gcm-v1:"))
	_, _ = h.Write(masterKey)
	return h.Sum(nil)
}

// EncryptSecret encrypts plaintext with AES-256-GCM keyed from masterKey and returns base64(nonce||ciphertext).
func EncryptSecret(plaintext string, masterKey []byte) (string, error) {
	if len(masterKey) < 16 {
		return "", errors.New("auth: master key must be at least 16 bytes")
	}
	block, err := aes.NewCipher(deriveAES256Key(masterKey))
	if err != nil {
		return "", fmt.Errorf("auth: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("auth: aes gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("auth: generate gcm nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts an AES-256-GCM base64 ciphertext produced by EncryptSecret.
func DecryptSecret(ciphertextB64 string, masterKey []byte) (string, error) {
	if len(masterKey) < 16 {
		return "", errors.New("auth: master key must be at least 16 bytes")
	}
	raw, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return "", fmt.Errorf("auth: decode encrypted secret: %w", err)
	}
	block, err := aes.NewCipher(deriveAES256Key(masterKey))
	if err != nil {
		return "", fmt.Errorf("auth: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("auth: aes gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("auth: encrypted secret truncated")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("auth: decrypt secret: %w", err)
	}
	return string(plain), nil
}

const recoveryAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// GenerateRecoveryCodes generates count random single-use recovery codes formatted
// as XXXX-XXXX-XXXX and returns both the one-time plaintexts and their Argon2id hashes.
func GenerateRecoveryCodes(count int) (plaintexts []string, hashes []string, err error) {
	if count <= 0 {
		count = 10
	}
	plaintexts = make([]string, 0, count)
	hashes = make([]string, 0, count)

	buf := make([]byte, 12)
	for i := 0; i < count; i++ {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, fmt.Errorf("auth: generate recovery code: %w", err)
		}
		var sb strings.Builder
		for j := 0; j < 12; j++ {
			if j == 4 || j == 8 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(buf[j])%len(recoveryAlphabet)])
		}
		code := sb.String()
		h, err := HashPassword(code)
		if err != nil {
			return nil, nil, err
		}
		plaintexts = append(plaintexts, code)
		hashes = append(hashes, h)
	}
	return plaintexts, hashes, nil
}

// ConsumeRecoveryCode validates code against Argon2id-hashed recovery codes and, on match,
// returns the remaining hashes with the consumed code permanently removed.
func ConsumeRecoveryCode(code string, hashes []string) (remaining []string, ok bool) {
	normalized := strings.ToUpper(strings.TrimSpace(code))
	if normalized == "" || len(hashes) == 0 {
		return hashes, false
	}

	matchIdx := -1
	for i, h := range hashes {
		valid, err := VerifyPassword(normalized, h)
		if err == nil && valid && matchIdx == -1 {
			matchIdx = i
		}
	}
	if matchIdx == -1 {
		return hashes, false
	}

	out := make([]string, 0, len(hashes)-1)
	out = append(out, hashes[:matchIdx]...)
	out = append(out, hashes[matchIdx+1:]...)
	return out, true
}
