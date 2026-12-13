package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrXSSDetected = errors.New("disallowed HTML/script content in text input")

	dangerousHTMLRe = regexp.MustCompile(`(?i)(<\s*script|</\s*script|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|on[a-z]+\s*=|<\s*iframe|<\s*svg|<\s*object|<\s*embed)`)
)

// ValidateSafeText ensures free-text input (such as profile notes) is valid UTF-8,
// within length bounds, free of control characters, and free of dangerous HTML/script payloads.
func ValidateSafeText(raw string, maxLen int) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrXSSDetected
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxLen {
		return "", ErrInvalidInput
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return "", ErrXSSDetected
		}
	}
	if dangerousHTMLRe.MatchString(trimmed) {
		return "", ErrXSSDetected
	}
	if ContainsSQLInjectionPattern(trimmed) {
		return "", ErrSQLiSuspected
	}
	return trimmed, nil
}

// WriteJSON serializes payload safely with HTML escaping enabled (<, >, & escaped as \u003c etc.),
// strict Content-Type, nosniff, and no-store cache headers to mitigate JSON/XSS sniffing.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(payload); err != nil {
		http.Error(w, `{"error":"encoding failure"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// WriteError returns a structured JSON error without leaking internal stack traces or SQL details.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}
