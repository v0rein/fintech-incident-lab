package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"sync"
)

// Memory is the reference implementation; the Postgres store must behave the same.
type Memory struct {
	mu   sync.Mutex
	accs map[string]*Account
}

func NewMemory() *Memory { return &Memory{accs: map[string]*Account{}} }

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return hex.EncodeToString(b)
}

func validAccount(owner string, opening int64) error {
	if owner == "" || opening < 0 {
		return ErrInvalid
	}
	return nil
}

func validTransfer(from, to string, amount int64) error {
	if amount <= 0 || from == to {
		return ErrInvalid
	}
	return nil
}

func (m *Memory) CreateAccount(_ context.Context, owner string, opening int64) (Account, error) {
	if err := validAccount(owner, opening); err != nil {
		return Account{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a := &Account{ID: newID(), Owner: owner, Balance: opening}
	m.accs[a.ID] = a
	return *a, nil
}

func (m *Memory) Transfer(_ context.Context, from, to string, amount int64) error {
	if err := validTransfer(from, to, amount); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	src, dst := m.accs[from], m.accs[to]
	if src == nil || dst == nil {
		return ErrNotFound
	}
	if src.Balance < amount {
		return ErrInsufficient
	}
	if dst.Balance > math.MaxInt64-amount {
		return ErrInvalid
	}
	src.Balance -= amount
	dst.Balance += amount
	return nil
}

func (m *Memory) Balance(_ context.Context, id string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.accs[id]
	if a == nil {
		return 0, ErrNotFound
	}
	return a.Balance, nil
}
