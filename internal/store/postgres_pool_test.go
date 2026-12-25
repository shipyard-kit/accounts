package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"testing"
	"time"
)

type poolTestConnector struct{}

func (poolTestConnector) Connect(context.Context) (driver.Conn, error) { return poolTestConn{}, nil }
func (poolTestConnector) Driver() driver.Driver                        { return poolTestDriver{} }

type poolTestDriver struct{}

func (poolTestDriver) Open(string) (driver.Conn, error) { return poolTestConn{}, nil }

type poolTestConn struct{}

func (poolTestConn) Prepare(string) (driver.Stmt, error) { return nil, nil }
func (poolTestConn) Close() error                        { return nil }
func (poolTestConn) Begin() (driver.Tx, error)           { return nil, nil }
func (poolTestConn) Ping(context.Context) error          { return nil }

func TestResolvePostgresPoolLimitsDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	gotDefault := resolvePostgresPoolLimits(Config{MaxOpenConns: 8, MaxIdleConns: 2})
	if gotDefault.maxOpen != 8 || gotDefault.maxIdle != 2 {
		t.Fatalf("default pool counts = (%d, %d), want (8, 2)", gotDefault.maxOpen, gotDefault.maxIdle)
	}
	if gotDefault.connMaxIdleTime != 5*time.Minute || gotDefault.connMaxLifetime != 30*time.Minute {
		t.Fatalf("default lifecycle = (%v, %v), want (5m, 30m)", gotDefault.connMaxIdleTime, gotDefault.connMaxLifetime)
	}

	gotCustom := resolvePostgresPoolLimits(Config{
		MaxOpenConns:    4,
		MaxIdleConns:    1,
		ConnMaxIdleTime: 2 * time.Minute,
		ConnMaxLifetime: 15 * time.Minute,
	})
	if gotCustom.connMaxIdleTime != 2*time.Minute || gotCustom.connMaxLifetime != 15*time.Minute {
		t.Fatalf("custom lifecycle = (%v, %v), want (2m, 15m)", gotCustom.connMaxIdleTime, gotCustom.connMaxLifetime)
	}
}

func TestConfigurePostgresPoolEnforcesIdleAndLifetime(t *testing.T) {
	t.Parallel()

	t.Run("idle time closes idle connection", func(t *testing.T) {
		db := sql.OpenDB(poolTestConnector{})
		defer db.Close()

		configurePostgresPool(db, Config{
			MaxOpenConns:    4,
			MaxIdleConns:    2,
			ConnMaxIdleTime: 25 * time.Millisecond,
			ConnMaxLifetime: time.Minute,
		})
		if got := db.Stats().MaxOpenConnections; got != 4 {
			t.Fatalf("MaxOpenConnections = %d, want 4", got)
		}
		if err := db.PingContext(context.Background()); err != nil {
			t.Fatalf("ping: %v", err)
		}

		// database/sql's background connectionCleaner enforces a 1s minimum tick.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if db.Stats().MaxIdleTimeClosed >= 1 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("expected MaxIdleTimeClosed >= 1, got stats %+v", db.Stats())
	})

	t.Run("max lifetime closes aged connection", func(t *testing.T) {
		db := sql.OpenDB(poolTestConnector{})
		defer db.Close()

		configurePostgresPool(db, Config{
			MaxOpenConns:    4,
			MaxIdleConns:    2,
			ConnMaxIdleTime: time.Minute,
			ConnMaxLifetime: 25 * time.Millisecond,
		})
		if err := db.PingContext(context.Background()); err != nil {
			t.Fatalf("ping: %v", err)
		}
		time.Sleep(40 * time.Millisecond)
		if err := db.PingContext(context.Background()); err != nil {
			t.Fatalf("second ping after lifetime expiry: %v", err)
		}
		if got := db.Stats().MaxLifetimeClosed; got < 1 {
			t.Fatalf("expected MaxLifetimeClosed >= 1, got stats %+v", db.Stats())
		}
	})
}
