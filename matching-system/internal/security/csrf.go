package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	CSRFCookieNameDefault = "csrf_token"
	CSRFCookieNameHost    = "__Host-csrf"
	CSRFHeaderName        = "X-CSRF-Token"
	csrfTokenTTL          = 2 * time.Hour
)

var (
	ErrCSRFMissing       = errors.New("missing CSRF token or cookie")
	ErrCSRFMismatch      = errors.New("CSRF token mismatch")
	ErrCSRFInvalid       = errors.New("invalid or expired CSRF token")
	ErrCSRFOriginBlocked = errors.New("blocked untrusted request origin")
)

// CSRFProtector implements Synchronizer + Double-Submit HMAC-signed CSRF tokens
// bound to the user's session ID and validated alongside Origin/Sec-Fetch-Site headers.
type CSRFProtector struct {
	secret         []byte
	cookieSecure   bool
	allowedOrigins map[string]struct{}
}

// NewCSRFProtector creates a CSRF protector using an HMAC key and allowed Origin allowlist.
func NewCSRFProtector(secret []byte, cookieSecure bool, allowedOrigins []string) *CSRFProtector {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if trimmed := strings.TrimRight(strings.TrimSpace(o), "/"); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	keyCopy := make([]byte, len(secret))
	copy(keyCopy, secret)
	return &CSRFProtector{
		secret:         keyCopy,
		cookieSecure:   cookieSecure,
		allowedOrigins: allowed,
	}
}

// CookieName returns __Host-csrf when Secure cookies are enabled (browsers enforce HTTPS + Path=/ + no Domain).
func (p *CSRFProtector) CookieName() string {
	if p.cookieSecure {
		return CSRFCookieNameHost
	}
	return CSRFCookieNameDefault
}

// IssueToken generates an HMAC-SHA256 signed CSRF token bound to sessionID and sets the double-submit cookie.
func (p *CSRFProtector) IssueToken(w http.ResponseWriter, sessionID string) (string, error) {
	if sessionID == "" {
		sessionID = "anon"
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sessBind := p.sessionDigest(sessionID)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	payload := fmt.Sprintf("%s|%s|%s", sessBind, ts, base64.RawURLEncoding.EncodeToString(nonce))
	sig := p.sign(payload)
	token := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig

	http.SetCookie(w, &http.Cookie{
		Name:     p.CookieName(),
		Value:    token,
		Path:     "/",
		HttpOnly: false, // Readable by same-origin JS to populate X-CSRF-Token header
		Secure:   p.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(csrfTokenTTL.Seconds()),
	})
	return token, nil
}

// ValidateRequest verifies Origin/Sec-Fetch-Site, Double-Submit Cookie equality, HMAC signature, expiry, and session binding.
func (p *CSRFProtector) ValidateRequest(r *http.Request, sessionID string) error {
	if err := p.validateOriginHeaders(r); err != nil {
		return err
	}

	headerTok := strings.TrimSpace(r.Header.Get(CSRFHeaderName))
	if headerTok == "" {
		return ErrCSRFMissing
	}

	cookie, err := r.Cookie(p.CookieName())
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return ErrCSRFMissing
	}

	if subtle.ConstantTimeCompare([]byte(headerTok), []byte(cookie.Value)) != 1 {
		return ErrCSRFMismatch
	}

	return p.verifySignedToken(headerTok, sessionID)
}

func (p *CSRFProtector) validateOriginHeaders(r *http.Request) error {
	// Sec-Fetch-Site check (modern browsers)
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return ErrCSRFOriginBlocked
		}
	}

	// Origin / Referer allowlist check when header is supplied
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin != "" {
		if !p.isAllowedOrigin(origin, r) {
			return ErrCSRFOriginBlocked
		}
		return nil
	}

	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return ErrCSRFOriginBlocked
		}
		refOrigin := u.Scheme + "://" + u.Host
		if !p.isAllowedOrigin(refOrigin, r) {
			return ErrCSRFOriginBlocked
		}
	}
	return nil
}

func (p *CSRFProtector) isAllowedOrigin(origin string, r *http.Request) bool {
	if _, ok := p.allowedOrigins[origin]; ok {
		return true
	}
	// Also allow exact match against the request's own Host
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (p *CSRFProtector) verifySignedToken(token, sessionID string) error {
	if sessionID == "" {
		sessionID = "anon"
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return ErrCSRFInvalid
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrCSRFInvalid
	}
	payload := string(payloadBytes)
	expectedSig := p.sign(payload)
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return ErrCSRFInvalid
	}

	fields := strings.Split(payload, "|")
	if len(fields) != 3 {
		return ErrCSRFInvalid
	}
	expectedBind := p.sessionDigest(sessionID)
	if subtle.ConstantTimeCompare([]byte(fields[0]), []byte(expectedBind)) != 1 {
		return ErrCSRFInvalid
	}

	issuedUnix, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return ErrCSRFInvalid
	}
	issuedAt := time.Unix(issuedUnix, 0)
	now := time.Now()
	if issuedAt.After(now.Add(1*time.Minute)) || now.Sub(issuedAt) > csrfTokenTTL {
		return ErrCSRFInvalid
	}
	return nil
}

func (p *CSRFProtector) sessionDigest(sessionID string) string {
	h := hmac.New(sha256.New, p.secret)
	h.Write([]byte("sess:" + sessionID))
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func (p *CSRFProtector) sign(payload string) string {
	h := hmac.New(sha256.New, p.secret)
	h.Write([]byte("csrf:" + payload))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
