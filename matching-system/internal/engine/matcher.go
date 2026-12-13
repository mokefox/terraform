package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/hasegawa/matching-system/internal/domain"
	"github.com/hasegawa/matching-system/internal/queue"
)

// Matcher consumes matchmaking requests from the Queue, pairs compatible players
// using the Valkey/in-memory pool, broadcasts MatchNotifications via Pub/Sub,
// and offloads MySQL persistence onto the async persist stream.
type Matcher struct {
	backend          queue.Backend
	workers          int
	baseRatingWindow int
	maxRatingWindow  int
}

func NewMatcher(backend queue.Backend, workers, baseWindow, maxWindow int) *Matcher {
	if workers <= 0 {
		workers = 2
	}
	if baseWindow <= 0 {
		baseWindow = 150
	}
	if maxWindow < baseWindow {
		maxWindow = baseWindow
	}
	return &Matcher{
		backend:          backend,
		workers:          workers,
		baseRatingWindow: baseWindow,
		maxRatingWindow:  maxWindow,
	}
}

// Run starts the matcher worker pool until ctx is cancelled.
func (m *Matcher) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < m.workers; i++ {
		wg.Add(1)
		consumer := fmt.Sprintf("matcher-%d", i+1)
		go func() {
			defer wg.Done()
			m.workerLoop(ctx, consumer)
		}()
	}
	wg.Wait()
}

func (m *Matcher) workerLoop(ctx context.Context, consumer string) {
	for {
		if ctx.Err() != nil {
			return
		}
		msgs, err := m.backend.ReadMatchRequests(ctx, consumer, 16, 200*time.Millisecond)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[matcher:%s] read stream error: %v", consumer, err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		for _, msg := range msgs {
			if err := m.processTicketMessage(ctx, msg.Payload); err != nil {
				log.Printf("[matcher:%s] process message %s error: %v", consumer, msg.ID, err)
				continue
			}
			if err := m.backend.AckMatchRequest(ctx, msg.ID); err != nil {
				log.Printf("[matcher:%s] ack %s error: %v", consumer, msg.ID, err)
			}
		}
	}
}

func (m *Matcher) processTicketMessage(ctx context.Context, payload []byte) error {
	var ticket domain.MatchTicket
	if err := json.Unmarshal(payload, &ticket); err != nil {
		return err
	}

	window := m.computeRatingWindow(ticket.EnqueuedAt)
	minRating := ticket.Rating - window
	maxRating := ticket.Rating + window

	opponent, err := m.backend.PopCompatibleOpponent(ctx, &ticket, minRating, maxRating)
	if err != nil {
		return err
	}
	if opponent == nil {
		return m.backend.AddToPool(ctx, &ticket)
	}

	now := time.Now().UTC()
	latencyMs := now.Sub(opponent.EnqueuedAt).Milliseconds()
	if cur := now.Sub(ticket.EnqueuedAt).Milliseconds(); cur < latencyMs {
		latencyMs = cur
	}
	if latencyMs < 0 {
		latencyMs = 0
	}

	match := &domain.MatchResult{
		MatchID:       uuid.NewString(),
		Mode:          ticket.Mode,
		Region:        ticket.Region,
		Player1ID:     opponent.UserID,
		Player2ID:     ticket.UserID,
		Player1Rating: opponent.Rating,
		Player2Rating: ticket.Rating,
		Status:        "MATCHED",
		LatencyMs:     latencyMs,
		CreatedAt:     now,
	}

	// Fast cache for low-latency GET /matches/{id}
	if err := m.backend.CacheMatch(ctx, match, 30*time.Minute); err != nil {
		log.Printf("[matcher] cache match warning: %v", err)
	}

	// Real-time Pub/Sub notification to both players
	notif := &queue.MatchNotification{
		EventType: "match.found",
		Match:     match,
		Timestamp: now,
	}
	_ = m.backend.PublishMatchNotification(ctx, match.Player1ID, notif)
	_ = m.backend.PublishMatchNotification(ctx, match.Player2ID, notif)

	// Decoupled async persistence to MySQL via Persist Stream
	audit := &domain.AuditEvent{
		ID:        uuid.NewString(),
		EventType: "MATCH_CREATED",
		ActorID:   match.Player2ID,
		Details: map[string]string{
			"match_id":   match.MatchID,
			"mode":       match.Mode,
			"region":     match.Region,
			"player1_id": match.Player1ID,
			"player2_id": match.Player2ID,
		},
		IPHash:    "system-matcher",
		CreatedAt: now,
	}
	return m.backend.EnqueuePersistJob(ctx, &queue.PersistJob{
		Match: match,
		Audit: audit,
	})
}

func (m *Matcher) computeRatingWindow(enqueuedAt time.Time) int {
	waitSecs := int(time.Since(enqueuedAt).Seconds())
	if waitSecs < 0 {
		waitSecs = 0
	}
	window := m.baseRatingWindow + waitSecs*25
	if window > m.maxRatingWindow {
		return m.maxRatingWindow
	}
	return window
}
