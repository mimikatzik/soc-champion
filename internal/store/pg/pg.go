// Package pg — хранилище на PostgreSQL (pgx/v5).
package pg

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"soc-mvp/db"
	"soc-mvp/internal/model"
	"soc-mvp/internal/store"
)

type Store struct{ pool *pgxpool.Pool }

// New подключается к БД, проверяет соединение и применяет схему (CREATE IF NOT EXISTS).
func New(ctx context.Context, url string) (*Store, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if _, err := pool.Exec(ctx, db.Schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("применение схемы: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("[]")
	}
	return b
}

func (s *Store) SaveEvent(ctx context.Context, e *model.Event) error {
	return s.pool.QueryRow(ctx, `
INSERT INTO events (event_time, source, type, username, src_ip, dst_host, message,
    failed_count, ports_scanned, class, confidence, score, level, needs_review,
    factors, reasons, missing, explanation, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
RETURNING id, created_at`,
		e.EventTime, e.Source, e.Type, e.Username, e.SrcIP, e.DstHost, e.Message,
		e.FailedCount, e.PortsScanned, e.Class, e.Confidence, e.Score, e.Level, e.NeedsReview,
		mustJSON(e.Factors), mustJSON(e.Reasons), mustJSON(e.Missing), e.Explanation, e.Status,
	).Scan(&e.ID, &e.CreatedAt)
}

func (s *Store) ListEvents(ctx context.Context, f model.Filter) ([]model.Event, error) {
	var where []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.Level != "" {
		where = append(where, "level = "+arg(f.Level))
	}
	if f.Status != "" {
		where = append(where, "status = "+arg(f.Status))
	}
	if f.NeedsReview != nil {
		where = append(where, "needs_review = "+arg(*f.NeedsReview))
	}
	q := `SELECT id, created_at, event_time, source, type, username, src_ip, dst_host, message,
    failed_count, ports_scanned, class, confidence, score, level, needs_review,
    factors, reasons, missing, explanation, status, final_class, final_level FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC"
	if f.Limit > 0 {
		q += " LIMIT " + arg(f.Limit)
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []model.Event{}
	for rows.Next() {
		var e model.Event
		var factors, reasons, missing []byte
		if err := rows.Scan(&e.ID, &e.CreatedAt, &e.EventTime, &e.Source, &e.Type, &e.Username,
			&e.SrcIP, &e.DstHost, &e.Message, &e.FailedCount, &e.PortsScanned, &e.Class,
			&e.Confidence, &e.Score, &e.Level, &e.NeedsReview, &factors, &reasons, &missing,
			&e.Explanation, &e.Status, &e.FinalClass, &e.FinalLevel); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(factors, &e.Factors)
		_ = json.Unmarshal(reasons, &e.Reasons)
		_ = json.Unmarshal(missing, &e.Missing)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) AddFeedback(ctx context.Context, fb *model.Feedback, upd store.Update) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
UPDATE events SET
    status      = CASE WHEN $2 <> '' THEN $2 ELSE status END,
    final_class = CASE WHEN $3 <> '' THEN $3 ELSE final_class END,
    final_level = CASE WHEN $4 <> '' THEN $4 ELSE final_level END
WHERE id = $1`, fb.EventID, upd.Status, upd.FinalClass, upd.FinalLevel)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	err = tx.QueryRow(ctx, `
INSERT INTO feedback (event_id, analyst, action, new_class, new_level, comment)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, created_at`,
		fb.EventID, fb.Analyst, fb.Action, fb.NewClass, fb.NewLevel, fb.Comment,
	).Scan(&fb.ID, &fb.CreatedAt)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
