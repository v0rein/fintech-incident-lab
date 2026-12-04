package store

import (
	"context"
	"errors"
	"math"
	"sync"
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

	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Both directions at once; rejections (insufficient) are fine, loss is not.
			if i%2 == 0 {
				_ = m.Transfer(ctx, a.ID, b.ID, 7)
			} else {
				_ = m.Transfer(ctx, b.ID, a.ID, 3)
			}
		}(i)
	}
	wg.Wait()

	ba, bb := mustBalance(t, m, a.ID), mustBalance(t, m, b.ID)
	if ba < 0 || bb < 0 {
		t.Fatalf("negative balance: a=%d b=%d", ba, bb)
	}
	if ba+bb != 1500 {
		t.Fatalf("money created or destroyed: a=%d b=%d total=%d, want 1500", ba, bb, ba+bb)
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

	t.Run("balance overflow", func(t *testing.T) {
		x, _ := s.CreateAccount(ctx, "x", math.MaxInt64)
		y, _ := s.CreateAccount(ctx, "y", math.MaxInt64)
		if err := s.Transfer(ctx, x.ID, y.ID, 1); !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v, want ErrInvalid", err)
		}
		if mustBalance(t, s, x.ID) != math.MaxInt64 || mustBalance(t, s, y.ID) != math.MaxInt64 {
			t.Fatal("balances changed by a rejected transfer")
		}
	})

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

	t.Run("valid transfer still works", func(t *testing.T) {
		if err := s.Transfer(ctx, a.ID, b.ID, 100); err != nil {
			t.Fatal(err)
		}
		if mustBalance(t, s, a.ID) != 0 || mustBalance(t, s, b.ID) != 150 {
			t.Fatal("wrong balances after exact-balance transfer")
		}
	})
}
