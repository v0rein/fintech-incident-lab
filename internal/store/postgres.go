package store

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The CHECK is a second line of defence: even a buggy transfer cannot overdraw.
const schema = `CREATE TABLE IF NOT EXISTS accounts (
	id      text   PRIMARY KEY,
	owner   text   NOT NULL,
	balance bigint NOT NULL CHECK (balance >= 0)
)`

type Postgres struct{ pool *pgxpool.Pool }

// startupTimeout bounds connect + schema so a blackholed DB fails fast
// (CrashLoopBackOff) instead of hanging the pod forever.
const startupTimeout = 10 * time.Second

const pingTimeout = 2 * time.Second

func NewPostgres(ctx context.Context, url string) (*Postgres, error) {
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, schema); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool}, nil
}

func (p *Postgres) Close() { p.pool.Close() }

func (p *Postgres) CreateAccount(ctx context.Context, owner string, opening int64) (Account, error) {
	if err := validAccount(owner, opening); err != nil {
		return Account{}, err
	}
	a := Account{ID: newID(), Owner: owner, Balance: opening}
	if _, err := p.pool.Exec(ctx, `INSERT INTO accounts (id, owner, balance) VALUES ($1, $2, $3)`, a.ID, a.Owner, a.Balance); err != nil {
		return Account{}, err
	}
	return a, nil
}

func (p *Postgres) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	// Reachable is not enough: a recreated database has no schema and every query fails.
	// The probe touches the table the API serves from.
	_, err := p.pool.Exec(ctx, `SELECT 1 FROM accounts LIMIT 1`)
	return err
}

// Transfer runs in one transaction. Both rows are locked with FOR UPDATE in id
// order, so concurrent transfers on one account serialise and opposite
// transfers on the same pair cannot deadlock.
func (p *Postgres) Transfer(ctx context.Context, from, to string, amount int64) error {
	if err := validTransfer(from, to, amount); err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	// WithoutCancel: a cancelled request context would abort the rollback too,
	// and pgx then discards the connection instead of returning it to the pool.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // no-op after Commit

	rows, err := tx.Query(ctx, `SELECT id, balance FROM accounts WHERE id = ANY($1) ORDER BY id FOR UPDATE`, []string{from, to})
	if err != nil {
		return err
	}
	bal := map[string]int64{}
	for rows.Next() {
		var id string
		var b int64
		if err := rows.Scan(&id, &b); err != nil {
			rows.Close()
			return err
		}
		bal[id] = b
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(bal) != 2 {
		return ErrNotFound
	}
	if bal[from] < amount {
		return ErrInsufficient
	}
	if bal[to] > math.MaxInt64-amount {
		return ErrInvalid
	}
	if _, err := tx.Exec(ctx, `UPDATE accounts SET balance = balance - $2 WHERE id = $1`, from, amount); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE accounts SET balance = balance + $2 WHERE id = $1`, to, amount); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) Balance(ctx context.Context, id string) (int64, error) {
	if err := validID(id); err != nil {
		return 0, err
	}
	var b int64
	err := p.pool.QueryRow(ctx, `SELECT balance FROM accounts WHERE id = $1`, id).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return b, err
}
