package security

import (
	"errors"
	"net/mail"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

var (
	ErrInvalidInput     = errors.New("invalid input")
	ErrSQLiSuspected    = errors.New("disallowed SQL syntax in input")
	ErrDisallowedColumn = errors.New("disallowed sort or filter identifier")

	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)
	regionRe   = regexp.MustCompile(`^(ap-northeast-1|us-east-1|eu-west-1|global)$`)
	modeRe     = regexp.MustCompile(`^(ranked_1v1|casual_1v1|arena_duo)$`)

	// Defense-in-depth pattern detector (complements parameterized queries).
	sqliPatternRe = regexp.MustCompile(`(?i)(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|\band\b\s+1\s*=\s*1|;\s*drop\b|;\s*delete\b|/\*|\*/|--\s|xp_cmdshell|sleep\s*\(|benchmark\s*\()`)
)

// ValidateUsername enforces strict alphanumeric/underscore/hyphen rules.
func ValidateUsername(u string) (string, error) {
	trimmed := strings.TrimSpace(u)
	if !usernameRe.MatchString(trimmed) {
		return "", ErrInvalidInput
	}
	return trimmed, nil
}

// ValidateEmail validates RFC 5322 email syntax and rejects SQLi/control characters.
func ValidateEmail(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 5 || len(trimmed) > 254 {
		return "", ErrInvalidInput
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") || ContainsSQLInjectionPattern(trimmed) {
		return "", ErrSQLiSuspected
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", ErrInvalidInput
	}
	return strings.ToLower(addr.Address), nil
}

// ValidateRegion enforces an explicit allowlist of regions.
func ValidateRegion(r string) (string, error) {
	trimmed := strings.TrimSpace(r)
	if !regionRe.MatchString(trimmed) {
		return "", ErrInvalidInput
	}
	return trimmed, nil
}

// ValidateMode enforces an explicit allowlist of matchmaking modes.
func ValidateMode(m string) (string, error) {
	trimmed := strings.TrimSpace(m)
	if !modeRe.MatchString(trimmed) {
		return "", ErrInvalidInput
	}
	return trimmed, nil
}

// ValidateRating validates ELO rating bounds.
func ValidateRating(r int) (int, error) {
	if r < 100 || r > 4000 {
		return 0, ErrInvalidInput
	}
	return r, nil
}

// ValidateUUID ensures IDs are strictly canonical UUIDs before hitting storage queries.
func ValidateUUID(id string) (string, error) {
	parsed, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return "", ErrInvalidInput
	}
	return parsed.String(), nil
}

// ContainsSQLInjectionPattern performs early defense-in-depth inspection on free-text inputs.
// Note: Primary SQLi prevention is ALWAYS prepared statements / parameterized queries.
func ContainsSQLInjectionPattern(s string) bool {
	if strings.ContainsRune(s, '\x00') {
		return true
	}
	return sqliPatternRe.MatchString(s)
}

// AllowedSortColumn maps a user-supplied sort parameter through a strict allowlist
// so dynamic ORDER BY clauses can never be injected.
func AllowedSortColumn(input string, allowlist map[string]string) (string, error) {
	col, ok := allowlist[strings.TrimSpace(input)]
	if !ok {
		return "", ErrDisallowedColumn
	}
	return col, nil
}
