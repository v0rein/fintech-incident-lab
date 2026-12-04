// Package store holds account state. Amounts are int64 minor units.
package store

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"
)

var (
	ErrInvalid      = errors.New("invalid request")
	ErrInsufficient = errors.New("insufficient funds")
	ErrNotFound     = errors.New("account not found")
)

const (
	// MaxOpening caps one account's opening balance: 100_000_000_000 minor
	// units (1 billion major units at 2 decimals). CreateAccount is
	// unauthenticated, so without a cap a caller could mint any amount.
	MaxOpening int64 = 100_000_000_000
	// MaxOwnerLen and MaxIDLen are in characters (runes).
	MaxOwnerLen = 64
	MaxIDLen    = 64
)

type Account struct {
	ID      string `json:"id"`
	Owner   string `json:"owner"`
	Balance int64  `json:"balance"`
}

type Store interface {
	CreateAccount(ctx context.Context, owner string, opening int64) (Account, error)
	// Transfer moves amount between two accounts atomically, or changes nothing.
	Transfer(ctx context.Context, from, to string, amount int64) error
	Balance(ctx context.Context, id string) (int64, error)
	// Ping reports whether the store can serve (readiness): reachable and, for Postgres, schema present.
	Ping(ctx context.Context) error
}

// validText is shared by every store so they accept exactly the same input:
// non-empty, valid UTF-8, no NUL (Postgres rejects it with SQLSTATE 22021),
// at most max characters.
func validText(s string, max int) bool {
	return s != "" && utf8.ValidString(s) && !strings.ContainsRune(s, 0) && utf8.RuneCountInString(s) <= max
}

func validAccount(owner string, opening int64) error {
	if !validText(owner, MaxOwnerLen) || opening < 0 || opening > MaxOpening {
		return ErrInvalid
	}
	return nil
}

func validID(id string) error {
	if !validText(id, MaxIDLen) {
		return ErrInvalid
	}
	return nil
}

func validTransfer(from, to string, amount int64) error {
	if validID(from) != nil || validID(to) != nil || amount <= 0 || from == to {
		return ErrInvalid
	}
	return nil
}
