// Package store — интерфейс хранилища событий и обратной связи.
package store

import (
	"context"
	"errors"

	"soc-mvp/internal/model"
)

var ErrNotFound = errors.New("событие не найдено")

// Update — изменения события после решения аналитика (пустые поля не трогаются).
type Update struct {
	Status     string
	FinalClass string
	FinalLevel string
}

type Store interface {
	SaveEvent(ctx context.Context, e *model.Event) error
	ListEvents(ctx context.Context, f model.Filter) ([]model.Event, error)
	AddFeedback(ctx context.Context, fb *model.Feedback, upd Update) error
	Close()
}
