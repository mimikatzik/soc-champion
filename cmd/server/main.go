package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"soc-mvp/internal/api"
	"soc-mvp/internal/config"
	"soc-mvp/internal/ctxstore"
	"soc-mvp/internal/engine"
	"soc-mvp/internal/explain"
	"soc-mvp/internal/store"
	"soc-mvp/internal/store/pg"
)

func main() {
	cfg := config.Load()

	var st store.Store
	if cfg.DatabaseURL != "" {
		p, err := pg.New(context.Background(), cfg.DatabaseURL)
		switch {
		case err == nil:
			st = p
			log.Println("хранилище: PostgreSQL")
		case cfg.DBFallbackMemory:
			log.Printf("PostgreSQL недоступна (%v) — работаю в памяти", err)
		default:
			log.Fatalf("PostgreSQL недоступна: %v", err)
		}
	}
	if st == nil {
		st = store.NewMemory()
		log.Println("хранилище: память (данные пропадут после остановки)")
	}
	defer st.Close()

	ex, err := explain.New(cfg.ExplainTemplateFn)
	if err != nil {
		log.Fatal(err)
	}
	h := &api.Handler{
		Store: st,
		Pipe: &api.Pipeline{
			Ctx: ctxstore.NewMemory(time.Duration(cfg.WindowMinutes)*time.Minute,
				cfg.CriticalAccounts, cfg.BadIPs, cfg.KnownLogins),
			Engine:    engine.Engine{ConfThreshold: cfg.ConfThreshold},
			Explainer: ex,
		},
	}

	srv := &http.Server{Addr: cfg.Addr, Handler: h.Routes(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Printf("слушаю %s (UI: http://localhost%s/)", cfg.Addr, cfg.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
