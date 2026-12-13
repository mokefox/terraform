package queue

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/hasegawa/matching-system/internal/domain"
)

var (
	ErrSessionNotFound = errors.New("session not found or expired")
	ErrMatchNotFound   = errors.New("cached match not found")
)

// StreamMessage represents a queued job retrieved from a stream consumer group.
type StreamMessage struct {
	ID      string
	Payload []byte
}

// PersistJob represents an asynchronous persistence & audit task offloaded from the matching hot path.
type PersistJob struct {
	Match *domain.MatchResult `json:"match,omitempty"`
	Audit *domain.AuditEvent  `json:"audit,omitempty"`
}

// MatchNotification is published via Pub/Sub as soon as two players are paired.
type MatchNotification struct {
	EventType string              `json:"event_type"`
	Match     *domain.MatchResult `json:"match"`
	Timestamp time.Time           `json:"timestamp"`
}

// Backend abstracts low-latency Queue (Streams), Match Pool (Sorted Sets),
// Pub/Sub (real-time notifications), and Session/Match cache backed by Valkey (or in-memory for tests/standalone).
type Backend interface {
	// Stream Queue: Matchmaking Requests
	EnsureGroups(ctx context.Context) error
	EnqueueMatchRequest(ctx context.Context, ticket *domain.MatchTicket) error
	ReadMatchRequests(ctx context.Context, consumer string, count int64, block time.Duration) ([]StreamMessage, error)
	AckMatchRequest(ctx context.Context, msgID string) error

	// Stream Queue: Async Persistence & Audit
	EnqueuePersistJob(ctx context.Context, job *PersistJob) error
	ReadPersistJobs(ctx context.Context, consumer string, count int64, block time.Duration) ([]StreamMessage, error)
	AckPersistJob(ctx context.Context, msgID string) error

	// Matchmaking Pool (Atomic Pop-Compatible by Rating)
	AddToPool(ctx context.Context, ticket *domain.MatchTicket) error
	PopCompatibleOpponent(ctx context.Context, self *domain.MatchTicket, minRating, maxRating int) (*domain.MatchTicket, error)
	RemoveFromPool(ctx context.Context, mode, region, userID string) error

	// Pub/Sub (Real-time Match Found Broadcast)
	PublishMatchNotification(ctx context.Context, userID string, notif *MatchNotification) error
	SubscribeUserNotifications(ctx context.Context, userID string) (<-chan *MatchNotification, func(), error)

	// Fast Cache & Sessions (stored keyed by SHA-256 hash of bearer token)
	SaveSession(ctx context.Context, tokenHash string, sess *domain.Session, ttl time.Duration) error
	GetSession(ctx context.Context, tokenHash string) (*domain.Session, error)
	DeleteSession(ctx context.Context, tokenHash string) error
	CacheMatch(ctx context.Context, match *domain.MatchResult, ttl time.Duration) error
	GetCachedMatch(ctx context.Context, matchID string) (*domain.MatchResult, error)

	Close() error
}

func marshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

func unmarshalJSON[T any](b []byte) (*T, error) {
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
