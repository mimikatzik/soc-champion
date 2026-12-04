package store

import (
	"context"
	"sync"
	"time"

	"soc-mvp/internal/model"
)

// Memory — хранилище в памяти (режим без PostgreSQL).
type Memory struct {
	mu       sync.Mutex
	events   []model.Event
	feedback []model.Feedback
	nextEv   int64
	nextFb   int64
}

func NewMemory() *Memory { return &Memory{nextEv: 1, nextFb: 1} }

func (m *Memory) SaveEvent(_ context.Context, e *model.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.ID = m.nextEv
	m.nextEv++
	e.CreatedAt = time.Now().UTC()
	m.events = append(m.events, *e)
	return nil
}

func (m *Memory) ListEvents(_ context.Context, f model.Filter) ([]model.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []model.Event{}
	for i := len(m.events) - 1; i >= 0; i-- { // новые сверху
		e := m.events[i]
		if f.Level != "" && e.Level != f.Level {
			continue
		}
		if f.Status != "" && e.Status != f.Status {
			continue
		}
		if f.NeedsReview != nil && e.NeedsReview != *f.NeedsReview {
			continue
		}
		out = append(out, e)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

func (m *Memory) AddFeedback(_ context.Context, fb *model.Feedback, upd Update) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.events {
		if m.events[i].ID != fb.EventID {
			continue
		}
		if upd.Status != "" {
			m.events[i].Status = upd.Status
		}
		if upd.FinalClass != "" {
			m.events[i].FinalClass = upd.FinalClass
		}
		if upd.FinalLevel != "" {
			m.events[i].FinalLevel = upd.FinalLevel
		}
		fb.ID = m.nextFb
		m.nextFb++
		fb.CreatedAt = time.Now().UTC()
		m.feedback = append(m.feedback, *fb)
		return nil
	}
	return ErrNotFound
}

func (m *Memory) Close() {}
