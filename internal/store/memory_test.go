package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func mustBalance(t *testing.T, s Store, id string) int64 {
	t.Helper()
	b, err := s.Balance(context.Background(), id)
	if err != nil {
		t.Fatalf("Balance(%s): %v", id, err)
	}
	return b
}

func TestMemoryStore_Transfer_PreservesTotal(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	a, _ := m.CreateAccount(ctx, "a", 1000)
	b, _ := m.CreateAccount(ctx, "b", 500)

	// 100 x 7 from a and 100 x 3 from b. Neither balance can run dry, so all
	// 200 must succeed: a = 1000-700+300 = 600, b = 500+700-300 = 900.
	var ok atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				err = m.Transfer(ctx, a.ID, b.ID, 7)
			} else {
				err = m.Transfer(ctx, b.ID, a.ID, 3)
			}
			if err != nil {
				t.Errorf("transfer: %v", err)
				return
			}
			ok.Add(1)
		}(i)
	}
	wg.Wait()

	if ok.Load() != 200 {
		t.Fatalf("successful transfers = %d, want 200", ok.Load())
	}
	if ba, bb := mustBalance(t, m, a.ID), mustBalance(t, m, b.ID); ba != 600 || bb != 900 {
		t.Fatalf("a=%d b=%d, want a=600 b=900", ba, bb)
	}
}
func TestStore_Rejects_Zero_Negative_Self_Unknown_Overdraft(t *testing.T) {
	rejectsSuite(t, NewMemory())
}

// rejectsSuite is shared with the Postgres integration test so both stores
// obey the same contract.
func rejectsSuite(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	a, _ := s.CreateAccount(ctx, "a", 100)
	b, _ := s.CreateAccount(ctx, "b", 50)

	cases := []struct {
		name     string
		from, to string
		amount   int64
		want     error
	}{
		{"zero amount", a.ID, b.ID, 0, ErrInvalid},
		{"negative amount", a.ID, b.ID, -5, ErrInvalid},
		{"same account", a.ID, a.ID, 10, ErrInvalid},
		{"unknown source", "missing", b.ID, 10, ErrNotFound},
		{"unknown destination", a.ID, "missing", 10, ErrNotFound},
		{"overdraft", a.ID, b.ID, 101, ErrInsufficient},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := s.Transfer(ctx, c.from, c.to, c.amount)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if ba, bb := mustBalance(t, s, a.ID), mustBalance(t, s, b.ID); ba != 100 || bb != 50 {
				t.Fatalf("balances changed by a rejected transfer: a=%d b=%d", ba, bb)
			}
		})
	}

	t.Run("bad account input", func(t *testing.T) {
		if _, err := s.CreateAccount(ctx, "n", -1); !errors.Is(err, ErrInvalid) {
			t.Fatalf("negative opening: err = %v, want ErrInvalid", err)
		}
		if _, err := s.CreateAccount(ctx, "", 1); !errors.Is(err, ErrInvalid) {
			t.Fatalf("empty owner: err = %v, want ErrInvalid", err)
		}
		if _, err := s.Balance(ctx, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown balance: err = %v, want ErrNotFound", err)
		}
	})

	// Both stores must reject identically; Postgres alone would 500 on NUL.
	t.Run("hostile text", func(t *testing.T) {
		long := strings.Repeat("x", MaxIDLen+1)
		bad := map[string]string{"nul": "a\x00b", "invalid utf8": "a\xffb", "too long": long}
		for name, v := range bad {
			if _, err := s.CreateAccount(ctx, v, 1); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s owner: err = %v, want ErrInvalid", name, err)
			}
			if _, err := s.Balance(ctx, v); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s balance id: err = %v, want ErrInvalid", name, err)
			}
			if err := s.Transfer(ctx, v, b.ID, 1); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s from: err = %v, want ErrInvalid", name, err)
			}
			if err := s.Transfer(ctx, a.ID, v, 1); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s to: err = %v, want ErrInvalid", name, err)
			}
		}
		if _, err := s.CreateAccount(ctx, strings.Repeat("é", MaxOwnerLen), 1); err != nil {
			t.Errorf("owner at the cap (multi-byte runes) rejected: %v", err)
		}
	})

	t.Run("opening cap", func(t *testing.T) {
		if _, err := s.CreateAccount(ctx, "rich", MaxOpening); err != nil {
			t.Errorf("opening == MaxOpening: %v", err)
		}
		if _, err := s.CreateAccount(ctx, "richer", MaxOpening+1); !errors.Is(err, ErrInvalid) {
			t.Errorf("opening > MaxOpening: err = %v, want ErrInvalid", err)
		}
	})

	t.Run("ping", func(t *testing.T) {
		if err := s.Ping(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("valid transfer still works", func(t *testing.T) {
		if err := s.Transfer(ctx, a.ID, b.ID, 100); err != nil {
			t.Fatal(err)
		}
		if mustBalance(t, s, a.ID) != 0 || mustBalance(t, s, b.ID) != 150 {
			t.Fatal("wrong balances after exact-balance transfer")
		}
	})
}
