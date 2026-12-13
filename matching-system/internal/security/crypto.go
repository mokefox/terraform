package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	cipherVersionPrefix = "v1:"
	gcmNonceSize        = 12

	argonTime    = 2
	argonMemory  = 19 * 1024 // 19 MiB (OWASP minimum recommended for interactive logins)
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
)

var (
	ErrInvalidCiphertext = errors.New("invalid or tampered ciphertext")
	ErrInvalidPassword   = errors.New("invalid password format")
)

// KeyRing holds purpose-separated cryptographic keys derived from a master key via HKDF-SHA256.
type KeyRing struct {
	dataEncKey    []byte
	blindIndexKey []byte
	csrfKey       []byte
	ipHashKey     []byte
}

// NewKeyRing derives domain-separated subkeys from a 32-byte master key.
func NewKeyRing(masterKey []byte) (*KeyRing, error) {
	if len(masterKey) < 32 {
		return nil, errors.New("master key must be at least 32 bytes")
	}
	derive := func(info string) ([]byte, error) {
		r := hkdf.New(sha256.New, masterKey, nil, []byte(info))
		key := make([]byte, 32)
		if _, err := io.ReadFull(r, key); err != nil {
			return nil, err
		}
		return key, nil
	}

	dataKey, err := derive("matching-system:data-encryption:v1")
	if err != nil {
		return nil, err
	}
	bidxKey, err := derive("matching-system:blind-index:v1")
	if err != nil {
		return nil, err
	}
	csrfKey, err := derive("matching-system:csrf-hmac:v1")
	if err != nil {
		return nil, err
	}
	ipKey, err := derive("matching-system:ip-pseudonym:v1")
	if err != nil {
		return nil, err
	}

	return &KeyRing{
		dataEncKey:    dataKey,
		blindIndexKey: bidxKey,
		csrfKey:       csrfKey,
		ipHashKey:     ipKey,
	}, nil
}

// EncryptField encrypts plaintext using AES-256-GCM with Additional Authenticated Data (AAD).
// The AAD binds the ciphertext to a specific row/column context (e.g., "user:<id>:email")
// preventing ciphertext transplantation attacks.
func (kr *KeyRing) EncryptField(aad, plaintext string) ([]byte, error) {
	block, err := aes.NewCipher(kr.dataEncKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	sealed := aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	out := make([]byte, len(cipherVersionPrefix)+len(sealed))
	copy(out, cipherVersionPrefix)
	copy(out[len(cipherVersionPrefix):], sealed)
	return out, nil
}

// DecryptField verifies key version, authenticates AAD, and decrypts AES-256-GCM ciphertext.
func (kr *KeyRing) DecryptField(aad string, blob []byte) (string, error) {
	if len(blob) <= len(cipherVersionPrefix)+gcmNonceSize {
		return "", ErrInvalidCiphertext
	}
	if string(blob[:len(cipherVersionPrefix)]) != cipherVersionPrefix {
		return "", ErrInvalidCiphertext
	}
	raw := blob[len(cipherVersionPrefix):]

	block, err := aes.NewCipher(kr.dataEncKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := raw[:gcmNonceSize]
	ciphertext := raw[gcmNonceSize:]
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	return string(plain), nil
}

// BlindIndex computes a deterministic HMAC-SHA256 index for searching encrypted fields
// without exposing plaintext in database indexes.
func (kr *KeyRing) BlindIndex(value string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	mac := hmac.New(sha256.New, kr.blindIndexKey)
	mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))
}

// PseudonymizeIP computes a keyed HMAC-SHA256 digest of a client IP for privacy-preserving audit logs.
func (kr *KeyRing) PseudonymizeIP(ip string) string {
	mac := hmac.New(sha256.New, kr.ipHashKey)
	mac.Write([]byte(strings.TrimSpace(ip)))
	return hex.EncodeToString(mac.Sum(nil))
}

// CSRFSecret returns the HKDF-derived CSRF HMAC key.
func (kr *KeyRing) CSRFSecret() []byte {
	out := make([]byte, len(kr.csrfKey))
	copy(out, kr.csrfKey)
	return out
}

// HashPassword hashes a password using Argon2id with a random 16-byte salt.
func HashPassword(password string) (string, error) {
	if len(password) < 8 || len(password) > 128 {
		return "", ErrInvalidPassword
	}
	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword checks a plaintext password against a stored Argon2id PHC string in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var mem, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1
}

// GenerateRandomToken returns a URL-safe CSPRNG token of nBytes entropy.
func GenerateRandomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
