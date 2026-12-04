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

	"github.com/v0rein/fintech-incident-lab/internal/api"
	"github.com/v0rein/fintech-incident-lab/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var s store.Store = store.NewMemory()
	if url := os.Getenv("DATABASE_URL"); url != "" {
		p, err := store.NewPostgres(ctx, url)
		if err != nil {
			log.Fatalf("postgres: %v", err)
		}
		defer p.Close()
		s = p
	} else {
		log.Print("DATABASE_URL unset: using the in-memory store (data is lost on restart)")
	}

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           api.New(s),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("listening on %s", addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
