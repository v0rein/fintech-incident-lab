//go:build integration

package store

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Needs TEST_DATABASE_URL (make test-int sets it). Missing means fail, not skip:
// a skipped concurrency test would look green and prove nothing.
func newTestPostgres(t *testing.T) *Postgres {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("TEST_DATABASE_URL not set; run `make test-int`")
	}
	p, err := NewPostgres(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestPostgres_Rejects_Zero_Negative_Self_Unknown_Overdraft(t *testing.T) {
	rejectsSuite(t, newTestPostgres(t))
}

func TestPostgres_Concurrent_Transfers_Never_Overdraw(t *testing.T) {
	ctx := context.Background()
	p := newTestPostgres(t)

	const (
		opening = 1000
		amount  = 10
		workers = 200 // 200 tries x 10 against 1000: exactly 100 can succeed
	)
	src, _ := p.CreateAccount(ctx, "src", opening)
	dst, _ := p.CreateAccount(ctx, "dst", 0)

	var ok, insufficient, other atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // release every goroutine at once so they pile onto one row
			switch err := p.Transfer(ctx, src.ID, dst.ID, amount); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrInsufficient):
				insufficient.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
				other.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	bs, bd := mustBalance(t, p, src.ID), mustBalance(t, p, dst.ID)
	if bs < 0 || bd < 0 {
		t.Fatalf("negative balance: src=%d dst=%d", bs, bd)
	}
	if bs+bd != opening {
		t.Fatalf("money created or destroyed: src=%d dst=%d total=%d, want %d", bs, bd, bs+bd, opening)
	}
	if got := ok.Load(); got != opening/amount {
		t.Fatalf("successful transfers = %d, want %d (insufficient=%d other=%d)", got, opening/amount, insufficient.Load(), other.Load())
	}
	if bs != 0 || bd != opening {
		t.Fatalf("src should be fully drained: src=%d dst=%d", bs, bd)
	}
}

// Opposite directions on the same pair would deadlock without a fixed lock order.
func TestPostgres_Opposite_Transfers_No_Deadlock(t *testing.T) {
	ctx := context.Background()
	p := newTestPostgres(t)
	a, _ := p.CreateAccount(ctx, "a", 10000)
	b, _ := p.CreateAccount(ctx, "b", 10000)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			from, to := a.ID, b.ID
			if i%2 == 1 {
				from, to = b.ID, a.ID
			}
			if err := p.Transfer(ctx, from, to, 1); err != nil {
				t.Errorf("transfer: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if total := mustBalance(t, p, a.ID) + mustBalance(t, p, b.ID); total != 20000 {
		t.Fatalf("total = %d, want 20000", total)
	}
}

// A pool pointed at a dead address must report not-ready, and construction must
// fail fast rather than hang.
func TestPostgres_Unreachable_Fails_Fast(t *testing.T) {
	start := time.Now()
	_, err := NewPostgres(context.Background(), "postgres://postgres@127.0.0.1:1/postgres?sslmode=disable&connect_timeout=2")
	if err == nil {
		t.Fatal("NewPostgres against a dead address succeeded")
	}
	if d := time.Since(start); d > startupTimeout+2*time.Second {
		t.Fatalf("took %v, want <= startupTimeout", d)
	}
}

// Readiness must mean "can serve": a database that is up but has lost its schema
// (pod recreated on an emptyDir) must fail Ping, not just accept a connection.
func TestPostgres_Ping_Fails_When_Schema_Missing(t *testing.T) {
	ctx := context.Background()
	p := newTestPostgres(t)
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("Ping with schema present: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `ALTER TABLE accounts RENAME TO accounts_hidden`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = p.pool.Exec(context.Background(), `ALTER TABLE accounts_hidden RENAME TO accounts`) })
	if err := p.Ping(ctx); err == nil {
		t.Fatal("Ping succeeded with the accounts table missing")
	}
}
