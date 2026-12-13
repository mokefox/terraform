package queue

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hasegawa/matching-system/internal/domain"
)

type cachedSession struct {
	sess      *domain.Session
	expiresAt time.Time
}

type cachedMatch struct {
	match     *domain.MatchResult
	expiresAt time.Time
}

// MemoryBackend implements Backend in-memory using Go channels (Streams), mutex-protected
// maps (Sorted Set pool), and fan-out subscriber channels (Pub/Sub) for tests & standalone mode.
type MemoryBackend struct {
	seq          atomic.Uint64
	matchStream  chan StreamMessage
	persistQueue chan StreamMessage

	poolMu sync.Mutex
	pools  map[string]map[string]*domain.MatchTicket // key: mode:region -> userID -> ticket

	pubMu sync.RWMutex
	subs  map[string]map[uint64]chan *MatchNotification

	cacheMu  sync.RWMutex
	sessions map[string]cachedSession
	matches  map[string]cachedMatch
}

// NewMemoryBackend creates a thread-safe in-memory queue/pubsub/cache backend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		matchStream:  make(chan StreamMessage, 4096),
		persistQueue: make(chan StreamMessage, 4096),
		pools:        make(map[string]map[string]*domain.MatchTicket),
		subs:         make(map[string]map[uint64]chan *MatchNotification),
		sessions:     make(map[string]cachedSession),
		matches:      make(map[string]cachedMatch),
	}
}

func (m *MemoryBackend) Close() error                       { return nil }
func (m *MemoryBackend) EnsureGroups(context.Context) error { return nil }

func (m *MemoryBackend) nextID() string {
	return fmt.Sprintf("%d-%d", time.Now().UnixMilli(), m.seq.Add(1))
}

func (m *MemoryBackend) EnqueueMatchRequest(ctx context.Context, ticket *domain.MatchTicket) error {
	raw, err := marshalJSON(ticket)
	if err != nil {
		return err
	}
	msg := StreamMessage{ID: m.nextID(), Payload: raw}
	select {
	case m.matchStream <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *MemoryBackend) ReadMatchRequests(ctx context.Context, _ string, count int64, block time.Duration) ([]StreamMessage, error) {
	return readChanBatch(ctx, m.matchStream, count, block)
}

func (m *MemoryBackend) AckMatchRequest(context.Context, string) error { return nil }

func (m *MemoryBackend) EnqueuePersistJob(ctx context.Context, job *PersistJob) error {
	raw, err := marshalJSON(job)
	if err != nil {
		return err
	}
	msg := StreamMessage{ID: m.nextID(), Payload: raw}
	select {
	case m.persistQueue <- msg:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *MemoryBackend) ReadPersistJobs(ctx context.Context, _ string, count int64, block time.Duration) ([]StreamMessage, error) {
	return readChanBatch(ctx, m.persistQueue, count, block)
}

func (m *MemoryBackend) AckPersistJob(context.Context, string) error { return nil }

func readChanBatch(ctx context.Context, ch <-chan StreamMessage, count int64, block time.Duration) ([]StreamMessage, error) {
	if count <= 0 {
		count = 1
	}
	timer := time.NewTimer(block)
	defer timer.Stop()

	var batch []StreamMessage
	select {
	case first := <-ch:
		batch = append(batch, first)
	case <-timer.C:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	for int64(len(batch)) < count {
		select {
		case msg := <-ch:
			batch = append(batch, msg)
		default:
			return batch, nil
		}
	}
	return batch, nil
}

func memPoolKey(mode, region string) string {
	return mode + ":" + region
}

func (m *MemoryBackend) AddToPool(_ context.Context, ticket *domain.MatchTicket) error {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()

	pk := memPoolKey(ticket.Mode, ticket.Region)
	if m.pools[pk] == nil {
		m.pools[pk] = make(map[string]*domain.MatchTicket)
	}
	cp := *ticket
	m.pools[pk][ticket.UserID] = &cp
	return nil
}

func (m *MemoryBackend) PopCompatibleOpponent(_ context.Context, self *domain.MatchTicket, minRating, maxRating int) (*domain.MatchTicket, error) {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()

	pk := memPoolKey(self.Mode, self.Region)
	pool := m.pools[pk]
	if len(pool) == 0 {
		return nil, nil
	}

	var best *domain.MatchTicket
	bestDiff := int(^uint(0) >> 1)
	for uid, candidate := range pool {
		if uid == self.UserID {
			continue
		}
		if candidate.Rating < minRating || candidate.Rating > maxRating {
			continue
		}
		diff := candidate.Rating - self.Rating
		if diff < 0 {
			diff = -diff
		}
		if best == nil || diff < bestDiff {
			best = candidate
			bestDiff = diff
		}
	}
	if best == nil {
		return nil, nil
	}
	delete(pool, best.UserID)
	cp := *best
	return &cp, nil
}

func (m *MemoryBackend) RemoveFromPool(_ context.Context, mode, region, userID string) error {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()
	if pool := m.pools[memPoolKey(mode, region)]; pool != nil {
		delete(pool, userID)
	}
	return nil
}

func (m *MemoryBackend) PublishMatchNotification(_ context.Context, userID string, notif *MatchNotification) error {
	m.pubMu.RLock()
	defer m.pubMu.RUnlock()

	userSubs := m.subs[userID]
	for _, subCh := range userSubs {
		select {
		case subCh <- notif:
		default:
		}
	}
	return nil
}

func (m *MemoryBackend) SubscribeUserNotifications(ctx context.Context, userID string) (<-chan *MatchNotification, func(), error) {
	subID := m.seq.Add(1)
	ch := make(chan *MatchNotification, 16)

	m.pubMu.Lock()
	if m.subs[userID] == nil {
		m.subs[userID] = make(map[uint64]chan *MatchNotification)
	}
	m.subs[userID][subID] = ch
	m.pubMu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			m.pubMu.Lock()
			if userSubs, ok := m.subs[userID]; ok {
				if c, exists := userSubs[subID]; exists {
					delete(userSubs, subID)
					close(c)
				}
				if len(userSubs) == 0 {
					delete(m.subs, userID)
				}
			}
			m.pubMu.Unlock()
		})
	}

	go func() {
		<-ctx.Done()
		cancel()
	}()

	return ch, cancel, nil
}

func (m *MemoryBackend) SaveSession(_ context.Context, tokenHash string, sess *domain.Session, ttl time.Duration) error {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	cp := *sess
	m.sessions[tokenHash] = cachedSession{sess: &cp, expiresAt: time.Now().Add(ttl)}
	return nil
}

func (m *MemoryBackend) GetSession(_ context.Context, tokenHash string) (*domain.Session, error) {
	m.cacheMu.RLock()
	entry, ok := m.sessions[tokenHash]
	m.cacheMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, ErrSessionNotFound
	}
	cp := *entry.sess
	return &cp, nil
}

func (m *MemoryBackend) DeleteSession(_ context.Context, tokenHash string) error {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	delete(m.sessions, tokenHash)
	return nil
}

func (m *MemoryBackend) CacheMatch(_ context.Context, match *domain.MatchResult, ttl time.Duration) error {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	cp := *match
	m.matches[match.MatchID] = cachedMatch{match: &cp, expiresAt: time.Now().Add(ttl)}
	return nil
}

func (m *MemoryBackend) GetCachedMatch(_ context.Context, matchID string) (*domain.MatchResult, error) {
	m.cacheMu.RLock()
	entry, ok := m.matches[matchID]
	m.cacheMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, ErrMatchNotFound
	}
	cp := *entry.match
	return &cp, nil
}
