package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds application, datastore, TLS, and cryptographic settings.
type Config struct {
	Env            string
	ListenAddr     string
	StandaloneMode bool

	// Security & Cryptography
	MasterKey      []byte // 32-byte root secret for HKDF subkey derivation
	TLSEnabled     bool
	TLSCertFile    string
	TLSKeyFile     string
	CookieSecure   bool
	AllowedOrigins []string

	// MySQL
	MySQLDSN        string
	MySQLTLSEnabled bool
	MySQLTLSCAFile  string

	// Valkey
	ValkeyAddr       string
	ValkeyPassword   string
	ValkeyTLSEnabled bool
	ValkeyTLSCAFile  string

	// Storage (Path Traversal Guarded)
	AvatarDir string

	// Matching Engine Tuning
	MatcherWorkers   int
	PersisterWorkers int
	BaseRatingWindow int
	MaxRatingWindow  int
}

// LoadFromEnv loads configuration from environment variables with secure defaults.
func LoadFromEnv() (*Config, error) {
	env := getEnv("APP_ENV", "development")

	masterKey, err := loadMasterKey(env)
	if err != nil {
		return nil, err
	}

	tlsEnabled := getEnvBool("TLS_ENABLED", true)
	cookieSecure := getEnvBool("COOKIE_SECURE", tlsEnabled)

	originsRaw := getEnv("ALLOWED_ORIGINS", "https://localhost:8443,https://127.0.0.1:8443")
	var origins []string
	for _, o := range strings.Split(originsRaw, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	avatarDir := getEnv("AVATAR_DIR", filepath.Join(".", "data", "avatars"))

	return &Config{
		Env:              env,
		ListenAddr:       getEnv("LISTEN_ADDR", "127.0.0.1:8443"),
		StandaloneMode:   getEnvBool("STANDALONE_MODE", true),
		MasterKey:        masterKey,
		TLSEnabled:       tlsEnabled,
		TLSCertFile:      os.Getenv("TLS_CERT_FILE"),
		TLSKeyFile:       os.Getenv("TLS_KEY_FILE"),
		CookieSecure:     cookieSecure,
		AllowedOrigins:   origins,
		MySQLDSN:         getEnv("MYSQL_DSN", "matching_app:localdev-app-pass-change-me@tcp(127.0.0.1:3306)/matching_db?parseTime=true&loc=UTC&multiStatements=false"),
		MySQLTLSEnabled:  getEnvBool("MYSQL_TLS_ENABLED", false),
		MySQLTLSCAFile:   os.Getenv("MYSQL_TLS_CA_FILE"),
		ValkeyAddr:       getEnv("VALKEY_ADDR", "127.0.0.1:6379"),
		ValkeyPassword:   os.Getenv("VALKEY_PASSWORD"),
		ValkeyTLSEnabled: getEnvBool("VALKEY_TLS_ENABLED", false),
		ValkeyTLSCAFile:  os.Getenv("VALKEY_TLS_CA_FILE"),
		AvatarDir:        avatarDir,
		MatcherWorkers:   getEnvInt("MATCHER_WORKERS", 4),
		PersisterWorkers: getEnvInt("PERSISTER_WORKERS", 2),
		BaseRatingWindow: getEnvInt("BASE_RATING_WINDOW", 150),
		MaxRatingWindow:  getEnvInt("MAX_RATING_WINDOW", 600),
	}, nil
}

func loadMasterKey(env string) ([]byte, error) {
	b64 := os.Getenv("APP_MASTER_KEY_B64")
	if b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("invalid APP_MASTER_KEY_B64: %w", err)
		}
		if len(raw) < 32 {
			return nil, errors.New("APP_MASTER_KEY_B64 must decode to at least 32 bytes")
		}
		return raw[:32], nil
	}

	if strings.EqualFold(env, "production") {
		return nil, errors.New("APP_MASTER_KEY_B64 is required in production environment")
	}

	// Generate an ephemeral CSPRNG key in non-production when unset (never hardcode secrets).
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate ephemeral master key: %w", err)
	}
	return key, nil
}

// BuildServerTLSConfig creates a hardened TLS configuration (TLS 1.2+ with AEAD cipher suites).
func BuildServerTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	var cert tls.Certificate
	var err error
	if certFile != "" && keyFile != "" {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS keypair: %w", err)
		}
	} else {
		cert, err = generateSelfSignedCert()
		if err != nil {
			return nil, fmt.Errorf("generate self-signed cert: %w", err)
		}
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}, nil
}

// BuildClientTLSConfig creates a TLS configuration for outbound MySQL/Valkey connections.
func BuildClientTLSConfig(caFile string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("failed to parse CA certificates")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-1 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
