package store

import (
	"context"
	"errors"

	"github.com/hasegawa/matching-system/internal/domain"
)

var (
	ErrNotFound      = errors.New("record not found")
	ErrDuplicateUser = errors.New("username or email already exists")
)

// Store defines persistent storage operations backed by MySQL (or encrypted memory store for tests).
// All implementations enforce parameterized queries and AES-256-GCM field-level encryption for PII.
type Store interface {
	CreateUser(ctx context.Context, user *domain.User) error
	GetUserByUsername(ctx context.Context, username string) (*domain.User, error)
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	GetUserByID(ctx context.Context, userID string) (*domain.User, error)
	UpdateAvatarKey(ctx context.Context, userID, avatarKey string) error

	SaveMatch(ctx context.Context, match *domain.MatchResult) error
	GetMatchByID(ctx context.Context, matchID string) (*domain.MatchResult, error)
	ListUserMatches(ctx context.Context, userID, sortBy string, limit int) ([]*domain.MatchResult, error)

	SaveAuditLog(ctx context.Context, evt *domain.AuditEvent) error

	Close() error
}
