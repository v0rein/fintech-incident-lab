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

const drainTimeout = 10 * time.Second

func openStore(ctx context.Context) (store.Store, func()) {
	if os.Getenv("STORE") == "memory" { // explicit opt-in, never a silent fallback
		log.Print("STORE=memory: in-memory store (data is lost on restart)")
		return store.NewMemory(), func() {}
	}
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		log.Fatal("DATABASE_URL is not set (set STORE=memory to use the in-memory store)")
	}
	p, err := store.NewPostgres(ctx, url)
	if err != nil {
		log.Fatalf("postgres: %v", err)
	}
	return p, p.Close
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	s, closeStore := openStore(ctx)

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

	// ListenAndServe returns the instant Shutdown is called, not when requests
	// drain. main must wait for Shutdown itself, or closeStore runs under
	// in-flight requests.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	log.Printf("listening on %s", addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err) // listen failed; nothing to drain
	}
	<-drained
	closeStore()
	log.Print("stopped")
}
