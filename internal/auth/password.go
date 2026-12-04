package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Password and Argon2id resource bounds to prevent CPU/memory DoS attacks.
const (
	MaxPasswordBytes     = 128
	maxArgon2MemoryKiB   = 256 * 1024 // 256 MiB
	maxArgon2Iterations  = 32
	maxArgon2Parallelism = 16
	minArgon2SaltBytes   = 8
	maxArgon2SaltBytes   = 64
	minArgon2HashBytes   = 16
	maxArgon2HashBytes   = 128
)

// Argon2Params configures Argon2id key derivation parameters.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params follows OWASP Argon2id recommendations while remaining
// responsive under concurrent requests and race-detector test runs.
var DefaultArgon2Params = Argon2Params{
	Memory:      19 * 1024, // 19 MiB
	Iterations:  2,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

// HashPassword hashes password with Argon2id using a fresh 16-byte random salt
// and returns a PHC-encoded string ($argon2id$v=19$m=...,t=...,p=...$salt$hash).
func HashPassword(password string) (string, error) {
	return HashPasswordWithParams(password, DefaultArgon2Params)
}

// HashPasswordWithParams hashes password with explicit Argon2id parameters.
func HashPasswordWithParams(password string, p Argon2Params) (string, error) {
	if password == "" {
		return "", errors.New("auth: password must not be empty")
	}
	if len(password) > MaxPasswordBytes {
		return "", fmt.Errorf("auth: password must be at most %d bytes", MaxPasswordBytes)
	}
	if p.SaltLength < 16 {
		p.SaltLength = 16
	}
	if p.KeyLength < 16 {
		p.KeyLength = 32
	}
	if p.Memory == 0 {
		p.Memory = DefaultArgon2Params.Memory
	}
	if p.Iterations == 0 {
		p.Iterations = DefaultArgon2Params.Iterations
	}
	if p.Parallelism == 0 {
		p.Parallelism = DefaultArgon2Params.Parallelism
	}

	salt := make([]byte, p.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
	encodedSalt := base64.RawStdEncoding.EncodeToString(salt)
	encodedHash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Iterations, p.Parallelism, encodedSalt, encodedHash), nil
}

// VerifyPassword compares a plaintext password against a PHC-encoded Argon2id hash
// using constant-time byte comparison.
func VerifyPassword(password, encodedHash string) (bool, error) {
	if password == "" || encodedHash == "" || len(password) > MaxPasswordBytes {
		return false, nil
	}

	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("auth: invalid argon2id hash format")
	}

	if !strings.HasPrefix(parts[2], "v=") {
		return false, errors.New("auth: missing argon2id version")
	}
	ver, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || ver != argon2.Version {
		return false, fmt.Errorf("auth: unsupported argon2id version %q", parts[2])
	}

	var memory, iterations uint32
	var parallelism uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, errors.New("auth: invalid argon2id params")
		}
		switch pair[0] {
		case "m":
			v, err := strconv.ParseUint(pair[1], 10, 32)
			if err != nil || v == 0 || v > maxArgon2MemoryKiB {
				return false, errors.New("auth: invalid argon2id memory param")
			}
			memory = uint32(v)
		case "t":
			v, err := strconv.ParseUint(pair[1], 10, 32)
			if err != nil || v == 0 || v > maxArgon2Iterations {
				return false, errors.New("auth: invalid argon2id time param")
			}
			iterations = uint32(v)
		case "p":
			v, err := strconv.ParseUint(pair[1], 10, 8)
			if err != nil || v == 0 || v > maxArgon2Parallelism {
				return false, errors.New("auth: invalid argon2id parallelism param")
			}
			parallelism = uint8(v)
		default:
			return false, fmt.Errorf("auth: unknown argon2id param %q", pair[0])
		}
	}
	if memory == 0 || iterations == 0 || parallelism == 0 {
		return false, errors.New("auth: incomplete argon2id params")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < minArgon2SaltBytes || len(salt) > maxArgon2SaltBytes {
		return false, errors.New("auth: invalid argon2id salt encoding")
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < minArgon2HashBytes || len(expectedHash) > maxArgon2HashBytes {
		return false, errors.New("auth: invalid argon2id hash encoding")
	}

	keyLen := uint32(len(expectedHash)) //nolint:gosec // len(expectedHash) is bounded by [minArgon2HashBytes, maxArgon2HashBytes]
	computed := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLen)
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}
