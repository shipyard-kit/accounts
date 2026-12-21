package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
)

// Serialize receipt read/modify/write across replicas. Fail fast on contention
// so waiters don't exhaust the pool needed by the projection writes.
func (s *postgresStore) WithAppleLock(ctx context.Context, id string, fn func() error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockApple(ctx, tx, id); err != nil {
		return err
	}
	return fn()
}
func lockApple(ctx context.Context, tx *sql.Tx, id string) error {
	var locked bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))", "apple:"+strings.ToLower(strings.TrimSpace(id))).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return errors.New("apple sync in progress")
	}
	return nil
}

var appleMemoryLock sync.Mutex

func (s *memoryStore) WithAppleLock(ctx context.Context, id string, fn func() error) error {
	appleMemoryLock.Lock()
	defer appleMemoryLock.Unlock()
	return fn()
}

// Only the owning store can reuse the transaction. Pass the callback context
// through every Apple projection, including reads with expiry side effects.
type appleTxKey struct{ owner *postgresStore }
type projectionSQL interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *postgresStore) appleTx(ctx context.Context) *sql.Tx {
	tx, _ := ctx.Value(appleTxKey{s}).(*sql.Tx)
	return tx
}
func (s *postgresStore) projection(ctx context.Context) projectionSQL {
	if tx := s.appleTx(ctx); tx != nil {
		return tx
	}
	return s.db
}
func (s *postgresStore) withProjectionTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if tx := s.appleTx(ctx); tx != nil {
		return fn(tx)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *postgresStore) WithAppleTx(ctx context.Context, id string, fn func(context.Context) error) error {
	return s.withProjectionTx(ctx, func(tx *sql.Tx) error {
		if err := lockApple(ctx, tx, id); err != nil {
			return err
		}
		return fn(context.WithValue(ctx, appleTxKey{s}, tx))
	})
}
func (s *memoryStore) WithAppleTx(ctx context.Context, id string, fn func(context.Context) error) error {
	return s.WithAppleLock(ctx, id, func() error { return fn(ctx) })
}
