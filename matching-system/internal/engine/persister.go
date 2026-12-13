package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/hasegawa/matching-system/internal/queue"
	"github.com/hasegawa/matching-system/internal/store"
)

// Persister consumes async persistence & audit jobs from the queue and writes them
// to MySQL without blocking the low-latency matchmaking hot path.
type Persister struct {
	backend queue.Backend
	store   store.Store
	workers int
}

func NewPersister(backend queue.Backend, st store.Store, workers int) *Persister {
	if workers <= 0 {
		workers = 2
	}
	return &Persister{
		backend: backend,
		store:   st,
		workers: workers,
	}
}

// Run starts the persistence worker pool until ctx is cancelled.
func (p *Persister) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < p.workers; i++ {
		wg.Add(1)
		consumer := fmt.Sprintf("persister-%d", i+1)
		go func() {
			defer wg.Done()
			p.workerLoop(ctx, consumer)
		}()
	}
	wg.Wait()
}

func (p *Persister) workerLoop(ctx context.Context, consumer string) {
	for {
		if ctx.Err() != nil {
			return
		}
		msgs, err := p.backend.ReadPersistJobs(ctx, consumer, 16, 200*time.Millisecond)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[persister:%s] read stream error: %v", consumer, err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		for _, msg := range msgs {
			if err := p.processPersistMessage(ctx, msg.Payload); err != nil {
				log.Printf("[persister:%s] persist %s error: %v", consumer, msg.ID, err)
				continue
			}
			if err := p.backend.AckPersistJob(ctx, msg.ID); err != nil {
				log.Printf("[persister:%s] ack %s error: %v", consumer, msg.ID, err)
			}
		}
	}
}

func (p *Persister) processPersistMessage(ctx context.Context, payload []byte) error {
	var job queue.PersistJob
	if err := json.Unmarshal(payload, &job); err != nil {
		return err
	}
	if job.Match != nil {
		if err := p.store.SaveMatch(ctx, job.Match); err != nil {
			return err
		}
	}
	if job.Audit != nil {
		if err := p.store.SaveAuditLog(ctx, job.Audit); err != nil {
			return err
		}
	}
	return nil
}
