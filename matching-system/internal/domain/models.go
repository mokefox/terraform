package domain

import "time"

// User represents a registered player/participant.
// Sensitive PII fields (Email, Note) are encrypted before persistence.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email,omitempty"`
	Note         string    `json:"note,omitempty"`
	PasswordHash string    `json:"-"`
	Rating       int       `json:"rating"`
	Region       string    `json:"region"`
	AvatarKey    string    `json:"avatar_key,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Session represents an authenticated user session stored in Valkey.
type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Rating    int       `json:"rating"`
	Region    string    `json:"region"`
	ExpiresAt time.Time `json:"expires_at"`
}

// MatchTicket represents a queued matchmaking request.
type MatchTicket struct {
	TicketID   string    `json:"ticket_id"`
	UserID     string    `json:"user_id"`
	Username   string    `json:"username"`
	Mode       string    `json:"mode"`
	Region     string    `json:"region"`
	Rating     int       `json:"rating"`
	EnqueuedAt time.Time `json:"enqueued_at"`
}

// MatchResult represents a completed pairing between two participants.
type MatchResult struct {
	MatchID       string    `json:"match_id"`
	Mode          string    `json:"mode"`
	Region        string    `json:"region"`
	Player1ID     string    `json:"player1_id"`
	Player2ID     string    `json:"player2_id"`
	Player1Rating int       `json:"player1_rating"`
	Player2Rating int       `json:"player2_rating"`
	Status        string    `json:"status"`
	LatencyMs     int64     `json:"latency_ms"`
	CreatedAt     time.Time `json:"created_at"`
}

// AuditEvent represents a security/audit trail record persisted asynchronously.
type AuditEvent struct {
	ID        string            `json:"id"`
	EventType string            `json:"event_type"`
	ActorID   string            `json:"actor_id"`
	Details   map[string]string `json:"details"`
	IPHash    string            `json:"ip_hash"`
	CreatedAt time.Time         `json:"created_at"`
}
