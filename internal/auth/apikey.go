package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

const (
	APIKeyEnvLive = "live"
	APIKeyEnvTest = "test"
)

// GeneratedAPIKey holds the one-time plaintext API key along with its non-secret
// prefix and HMAC-SHA-256 secret hash for database persistence.
type GeneratedAPIKey struct {
	Plaintext  string
	KeyPrefix  string
	SecretHash string
}

// GenerateAPIKey creates a new scoped API key in the canonical format:
// ocms_<env>_<16-hex-id>_<64-hex-secret>
// where <env> is "live" or "test".
func GenerateAPIKey(env string, secretKey []byte) (GeneratedAPIKey, error) {
	if env == "" {
		env = APIKeyEnvLive
	}
	if env != APIKeyEnvLive && env != APIKeyEnvTest {
		return GeneratedAPIKey{}, fmt.Errorf("auth: invalid api key env %q (must be live or test)", env)
	}
	if len(secretKey) < 16 {
		return GeneratedAPIKey{}, errors.New("auth: secret key must be at least 16 bytes")
	}

	idBytes := make([]byte, 8) // 16 hex chars
	if _, err := rand.Read(idBytes); err != nil {
		return GeneratedAPIKey{}, fmt.Errorf("auth: generate key id: %w", err)
	}
	secretBytes := make([]byte, 32) // 64 hex chars
	if _, err := rand.Read(secretBytes); err != nil {
		return GeneratedAPIKey{}, fmt.Errorf("auth: generate key secret: %w", err)
	}

	idHex := hex.EncodeToString(idBytes)
	secretHex := hex.EncodeToString(secretBytes)
	prefix := "ocms_" + env + "_" + idHex
	plaintext := prefix + "_" + secretHex

	return GeneratedAPIKey{
		Plaintext:  plaintext,
		KeyPrefix:  prefix,
		SecretHash: hashAPIKey(plaintext, secretKey),
	}, nil
}

// ParseAndHashAPIKey strictly validates the canonical API key format and computes
// its lookup prefix and HMAC-SHA-256 hash.
func ParseAndHashAPIKey(plaintext string, secretKey []byte) (keyPrefix, secretHash string, ok bool) {
	if len(secretKey) == 0 {
		return "", "", false
	}
	parts := strings.Split(plaintext, "_")
	if len(parts) != 4 {
		return "", "", false
	}
	if parts[0] != "ocms" {
		return "", "", false
	}
	if parts[1] != APIKeyEnvLive && parts[1] != APIKeyEnvTest {
		return "", "", false
	}
	if !isLowerHexOfLen(parts[2], 16) {
		return "", "", false
	}
	if !isLowerHexOfLen(parts[3], 64) {
		return "", "", false
	}

	prefix := parts[0] + "_" + parts[1] + "_" + parts[2]
	return prefix, hashAPIKey(plaintext, secretKey), true
}

// VerifyAPIKeyHash compares two API key hashes in constant time.
func VerifyAPIKeyHash(providedHash, storedHash string) bool {
	if providedHash == "" || storedHash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(providedHash), []byte(storedHash)) == 1
}

// IsAPIKeyPrefix reports whether a bearer token has the canonical API key prefix.
func IsAPIKeyPrefix(token string) bool {
	return strings.HasPrefix(token, "ocms_")
}

func hashAPIKey(plaintext string, secretKey []byte) string {
	mac := hmac.New(sha256.New, secretKey)
	_, _ = mac.Write([]byte("overtcms-api-key-v1:"))
	_, _ = mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil))
}

func isLowerHexOfLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidateAllowedIPs validates that every entry in allowedCIDRs is a valid IP address or CIDR block.
func ValidateAllowedIPs(allowedCIDRs []string) error {
	for _, raw := range allowedCIDRs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return errors.New("allowedIps contains an empty entry")
		}
		if strings.Contains(entry, "/") {
			if _, err := netip.ParsePrefix(entry); err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", entry, err)
			}
		} else {
			if _, err := netip.ParseAddr(entry); err != nil {
				return fmt.Errorf("invalid IP address %q: %w", entry, err)
			}
		}
	}
	return nil
}

// MatchesAllowedIPs reports whether remoteIP is permitted by allowedCIDRs.
// An empty allowedCIDRs list permits all IPs. Each entry may be a CIDR block
// (e.g. "10.0.0.0/8", "2001:db8::/32") or an exact IP address ("127.0.0.1", "::1").
func MatchesAllowedIPs(remoteIP string, allowedCIDRs []string) bool {
	if len(allowedCIDRs) == 0 {
		return true
	}

	host := strings.TrimSpace(remoteIP)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()

	for _, raw := range allowedCIDRs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				continue
			}
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			if prefix.Contains(addr) {
				return true
			}
		} else {
			allowedAddr, err := netip.ParseAddr(entry)
			if err != nil {
				continue
			}
			if allowedAddr.Unmap() == addr {
				return true
			}
		}
	}
	return false
}
