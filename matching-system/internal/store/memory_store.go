package store

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/hasegawa/matching-system/internal/domain"
	"github.com/hasegawa/matching-system/internal/security"
)

type encryptedUserRecord struct {
	ID           string
	Username     string
	EmailEnc     []byte
	EmailBidx    string
	NoteEnc      []byte
	PasswordHash string
	Rating       int
	Region       string
	AvatarKey    string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type encryptedAuditRecord struct {
	ID         string
	EventType  string
	ActorID    string
	PayloadEnc []byte
	IPHash     string
	CreatedAt  time.Time
}

// MemoryStore is an encrypted in-memory Store for unit/integration tests and standalone mode.
// It exercises the same AES-256-GCM field encryption, blind indexing, and sort allowlists as MySQLStore.
type MemoryStore struct {
	mu      sync.RWMutex
	keyring *security.KeyRing

	usersByID       map[string]*encryptedUserRecord
	userIDByName    map[string]string
	userIDByEmailBx map[string]string
	matches         map[string]*domain.MatchResult
	audits          map[string]*encryptedAuditRecord
}

func NewMemoryStore(keyring *security.KeyRing) *MemoryStore {
	return &MemoryStore{
		keyring:         keyring,
		usersByID:       make(map[string]*encryptedUserRecord),
		userIDByName:    make(map[string]string),
		userIDByEmailBx: make(map[string]string),
		matches:         make(map[string]*domain.MatchResult),
		audits:          make(map[string]*encryptedAuditRecord),
	}
}

func (m *MemoryStore) Close() error { return nil }

func (m *MemoryStore) CreateUser(_ context.Context, user *domain.User) error {
	emailEnc, err := m.keyring.EncryptField("user:"+user.ID+":email", user.Email)
	if err != nil {
		return err
	}
	emailBidx := m.keyring.BlindIndex(user.Email)

	var noteEnc []byte
	if user.Note != "" {
		noteEnc, err = m.keyring.EncryptField("user:"+user.ID+":note", user.Note)
		if err != nil {
			return err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.userIDByName[user.Username]; exists {
		return ErrDuplicateUser
	}
	if _, exists := m.userIDByEmailBx[emailBidx]; exists {
		return ErrDuplicateUser
	}

	rec := &encryptedUserRecord{
		ID:           user.ID,
		Username:     user.Username,
		EmailEnc:     emailEnc,
		EmailBidx:    emailBidx,
		NoteEnc:      noteEnc,
		PasswordHash: user.PasswordHash,
		Rating:       user.Rating,
		Region:       user.Region,
		AvatarKey:    user.AvatarKey,
		CreatedAt:    user.CreatedAt,
		UpdatedAt:    user.UpdatedAt,
	}
	m.usersByID[user.ID] = rec
	m.userIDByName[user.Username] = user.ID
	m.userIDByEmailBx[emailBidx] = user.ID
	return nil
}

func (m *MemoryStore) GetUserByUsername(_ context.Context, username string) (*domain.User, error) {
	m.mu.RLock()
	id, ok := m.userIDByName[username]
	if !ok {
		m.mu.RUnlock()
		return nil, ErrNotFound
	}
	rec := m.usersByID[id]
	m.mu.RUnlock()
	return m.decryptUser(rec)
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (*domain.User, error) {
	bidx := m.keyring.BlindIndex(email)
	m.mu.RLock()
	id, ok := m.userIDByEmailBx[bidx]
	if !ok {
		m.mu.RUnlock()
		return nil, ErrNotFound
	}
	rec := m.usersByID[id]
	m.mu.RUnlock()
	return m.decryptUser(rec)
}

func (m *MemoryStore) GetUserByID(_ context.Context, userID string) (*domain.User, error) {
	m.mu.RLock()
	rec, ok := m.usersByID[userID]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	return m.decryptUser(rec)
}

func (m *MemoryStore) decryptUser(rec *encryptedUserRecord) (*domain.User, error) {
	email, err := m.keyring.DecryptField("user:"+rec.ID+":email", rec.EmailEnc)
	if err != nil {
		return nil, err
	}
	var note string
	if len(rec.NoteEnc) > 0 {
		note, err = m.keyring.DecryptField("user:"+rec.ID+":note", rec.NoteEnc)
		if err != nil {
			return nil, err
		}
	}
	return &domain.User{
		ID:           rec.ID,
		Username:     rec.Username,
		Email:        email,
		Note:         note,
		PasswordHash: rec.PasswordHash,
		Rating:       rec.Rating,
		Region:       rec.Region,
		AvatarKey:    rec.AvatarKey,
		CreatedAt:    rec.CreatedAt,
		UpdatedAt:    rec.UpdatedAt,
	}, nil
}

func (m *MemoryStore) UpdateAvatarKey(_ context.Context, userID, avatarKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.usersByID[userID]
	if !ok {
		return ErrNotFound
	}
	rec.AvatarKey = avatarKey
	rec.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemoryStore) SaveMatch(_ context.Context, match *domain.MatchResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *match
	m.matches[match.MatchID] = &cp
	return nil
}

func (m *MemoryStore) GetMatchByID(_ context.Context, matchID string) (*domain.MatchResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res, ok := m.matches[matchID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *res
	return &cp, nil
}

func (m *MemoryStore) ListUserMatches(_ context.Context, userID, sortBy string, limit int) ([]*domain.MatchResult, error) {
	orderClause, err := security.AllowedSortColumn(sortBy, matchSortAllowlist)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}

	m.mu.RLock()
	var list []*domain.MatchResult
	for _, res := range m.matches {
		if res.Player1ID == userID || res.Player2ID == userID {
			cp := *res
			list = append(list, &cp)
		}
	}
	m.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool {
		switch orderClause {
		case "created_at ASC":
			return list[i].CreatedAt.Before(list[j].CreatedAt)
		case "latency_ms ASC":
			return list[i].LatencyMs < list[j].LatencyMs
		default:
			return list[i].CreatedAt.After(list[j].CreatedAt)
		}
	})

	if len(list) > limit {
		list = list[:limit]
	}
	return list, nil
}

func (m *MemoryStore) SaveAuditLog(_ context.Context, evt *domain.AuditEvent) error {
	rawDetails, err := json.Marshal(evt.Details)
	if err != nil {
		return err
	}
	enc, err := m.keyring.EncryptField("audit:"+evt.ID+":payload", string(rawDetails))
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits[evt.ID] = &encryptedAuditRecord{
		ID:         evt.ID,
		EventType:  evt.EventType,
		ActorID:    evt.ActorID,
		PayloadEnc: enc,
		IPHash:     evt.IPHash,
		CreatedAt:  evt.CreatedAt,
	}
	return nil
}

// RawEncryptedUserForTest exposes stored ciphertext bytes so tests can verify PII is encrypted at rest.
func (m *MemoryStore) RawEncryptedUserForTest(userID string) (emailEnc []byte, emailBidx string, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, exists := m.usersByID[userID]
	if !exists {
		return nil, "", false
	}
	return append([]byte(nil), rec.EmailEnc...), rec.EmailBidx, true
}
