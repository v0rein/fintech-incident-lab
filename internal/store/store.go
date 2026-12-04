// Package store holds account state. Amounts are int64 minor units.
package store

import (
	"context"
	"errors"
)

var (
	ErrInvalid      = errors.New("invalid request")
	ErrInsufficient = errors.New("insufficient funds")
	ErrNotFound     = errors.New("account not found")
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
}
