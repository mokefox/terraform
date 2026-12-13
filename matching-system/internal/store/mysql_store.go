package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/hasegawa/matching-system/internal/domain"
	"github.com/hasegawa/matching-system/internal/security"
)

const queryTimeout = 3 * time.Second

var matchSortAllowlist = map[string]string{
	"created_at_desc": "created_at DESC",
	"created_at_asc":  "created_at ASC",
	"latency_asc":     "latency_ms ASC",
	"":                "created_at DESC",
}

// MySQLStore implements Store using prepared/parameterized SQL statements and AES-256-GCM PII encryption.
type MySQLStore struct {
	db      *sql.DB
	keyring *security.KeyRing
}

// NewMySQLStore opens a MySQL connection pool with optional TLS and strict query parameterization.
func NewMySQLStore(dsn string, tlsCfg *tls.Config, keyring *security.KeyRing) (*MySQLStore, error) {
	if tlsCfg != nil {
		if err := mysql.RegisterTLSConfig("matching_tls", tlsCfg); err != nil {
			return nil, fmt.Errorf("register mysql tls: %w", err)
		}
		if !strings.Contains(dsn, "tls=") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn += sep + "tls=matching_tls"
		}
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(16)
	db.SetConnMaxLifetime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping mysql: %w", err)
	}
	return &MySQLStore{db: db, keyring: keyring}, nil
}

func (s *MySQLStore) Close() error {
	return s.db.Close()
}

func (s *MySQLStore) CreateUser(ctx context.Context, user *domain.User) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	emailEnc, err := s.keyring.EncryptField("user:"+user.ID+":email", user.Email)
	if err != nil {
		return err
	}
	emailBidx := s.keyring.BlindIndex(user.Email)

	var noteEnc []byte
	if user.Note != "" {
		noteEnc, err = s.keyring.EncryptField("user:"+user.ID+":note", user.Note)
		if err != nil {
			return err
		}
	}

	const q = `
		INSERT INTO users (id, username, email_enc, email_bidx, note_enc, password_hash, rating, region, avatar_key, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	_, err = s.db.ExecContext(ctx, q,
		user.ID,
		user.Username,
		emailEnc,
		emailBidx,
		noteEnc,
		user.PasswordHash,
		user.Rating,
		user.Region,
		user.AvatarKey,
		user.CreatedAt.UTC(),
		user.UpdatedAt.UTC(),
	)
	if err != nil {
		var me *mysql.MySQLError
		if errors.As(err, &me) && me.Number == 1062 {
			return ErrDuplicateUser
		}
		return err
	}
	return nil
}

func (s *MySQLStore) GetUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	const q = `
		SELECT id, username, email_enc, note_enc, password_hash, rating, region, COALESCE(avatar_key, ''), created_at, updated_at
		FROM users
		WHERE username = ?
		LIMIT 1
	`
	return s.scanUser(ctx, q, username)
}

func (s *MySQLStore) GetUserByEmail(ctx context.Context, email string) (*domain.User, error) {
	bidx := s.keyring.BlindIndex(email)
	const q = `
		SELECT id, username, email_enc, note_enc, password_hash, rating, region, COALESCE(avatar_key, ''), created_at, updated_at
		FROM users
		WHERE email_bidx = ?
		LIMIT 1
	`
	return s.scanUser(ctx, q, bidx)
}

func (s *MySQLStore) GetUserByID(ctx context.Context, userID string) (*domain.User, error) {
	const q = `
		SELECT id, username, email_enc, note_enc, password_hash, rating, region, COALESCE(avatar_key, ''), created_at, updated_at
		FROM users
		WHERE id = ?
		LIMIT 1
	`
	return s.scanUser(ctx, q, userID)
}

func (s *MySQLStore) scanUser(ctx context.Context, query string, arg any) (*domain.User, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var u domain.User
	var emailEnc, noteEnc []byte
	err := s.db.QueryRowContext(ctx, query, arg).Scan(
		&u.ID,
		&u.Username,
		&emailEnc,
		&noteEnc,
		&u.PasswordHash,
		&u.Rating,
		&u.Region,
		&u.AvatarKey,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	u.Email, err = s.keyring.DecryptField("user:"+u.ID+":email", emailEnc)
	if err != nil {
		return nil, err
	}
	if len(noteEnc) > 0 {
		u.Note, err = s.keyring.DecryptField("user:"+u.ID+":note", noteEnc)
		if err != nil {
			return nil, err
		}
	}
	return &u, nil
}

func (s *MySQLStore) UpdateAvatarKey(ctx context.Context, userID, avatarKey string) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	const q = `UPDATE users SET avatar_key = ?, updated_at = ? WHERE id = ?`
	res, err := s.db.ExecContext(ctx, q, avatarKey, time.Now().UTC(), userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (s *MySQLStore) SaveMatch(ctx context.Context, match *domain.MatchResult) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	const q = `
		INSERT INTO matches (id, mode, region, player1_id, player2_id, player1_rating, player2_rating, status, latency_ms, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE status = VALUES(status)
	`
	_, err := s.db.ExecContext(ctx, q,
		match.MatchID,
		match.Mode,
		match.Region,
		match.Player1ID,
		match.Player2ID,
		match.Player1Rating,
		match.Player2Rating,
		match.Status,
		match.LatencyMs,
		match.CreatedAt.UTC(),
	)
	return err
}

func (s *MySQLStore) GetMatchByID(ctx context.Context, matchID string) (*domain.MatchResult, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	const q = `
		SELECT id, mode, region, player1_id, player2_id, player1_rating, player2_rating, status, latency_ms, created_at
		FROM matches
		WHERE id = ?
		LIMIT 1
	`
	var m domain.MatchResult
	err := s.db.QueryRowContext(ctx, q, matchID).Scan(
		&m.MatchID,
		&m.Mode,
		&m.Region,
		&m.Player1ID,
		&m.Player2ID,
		&m.Player1Rating,
		&m.Player2Rating,
		&m.Status,
		&m.LatencyMs,
		&m.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *MySQLStore) ListUserMatches(ctx context.Context, userID, sortBy string, limit int) ([]*domain.MatchResult, error) {
	orderClause, err := security.AllowedSortColumn(sortBy, matchSortAllowlist)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	// orderClause is strictly resolved from matchSortAllowlist (never raw user input).
	q := `
		SELECT id, mode, region, player1_id, player2_id, player1_rating, player2_rating, status, latency_ms, created_at
		FROM matches
		WHERE player1_id = ? OR player2_id = ?
		ORDER BY ` + orderClause + `
		LIMIT ?
	`
	rows, err := s.db.QueryContext(ctx, q, userID, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*domain.MatchResult
	for rows.Next() {
		var m domain.MatchResult
		if err := rows.Scan(
			&m.MatchID,
			&m.Mode,
			&m.Region,
			&m.Player1ID,
			&m.Player2ID,
			&m.Player1Rating,
			&m.Player2Rating,
			&m.Status,
			&m.LatencyMs,
			&m.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, &m)
	}
	return out, rows.Err()
}

func (s *MySQLStore) SaveAuditLog(ctx context.Context, evt *domain.AuditEvent) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	rawDetails, err := json.Marshal(evt.Details)
	if err != nil {
		return err
	}
	payloadEnc, err := s.keyring.EncryptField("audit:"+evt.ID+":payload", string(rawDetails))
	if err != nil {
		return err
	}

	const q = `
		INSERT INTO audit_logs (id, event_type, actor_id, payload_enc, ip_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE event_type = VALUES(event_type)
	`
	_, err = s.db.ExecContext(ctx, q,
		evt.ID,
		evt.EventType,
		evt.ActorID,
		payloadEnc,
		evt.IPHash,
		evt.CreatedAt.UTC(),
	)
	return err
}
