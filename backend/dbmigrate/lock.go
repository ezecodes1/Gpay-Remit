// Package dbmigrate serializes schema migrations across instances with a
// PostgreSQL advisory lock, so two deploys starting at once cannot run the same
// migrations concurrently (#527).
package dbmigrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// LockKey identifies the migration lock. It is a fixed bigint so every
// instance that runs migrations contends for the same lock.
const LockKey int64 = 7265116497142181443

// DefaultTimeout bounds how long a process waits for the lock before giving up.
// A stuck holder therefore cannot block deploys forever.
const DefaultTimeout = 5 * time.Minute

// ErrLockTimeout is returned when the lock is still held after the timeout.
var ErrLockTimeout = errors.New("timed out waiting for the migration advisory lock")

// Acquire takes a session-level advisory lock on a dedicated connection. It
// waits until the lock is free or timeout elapses. The returned release
// function unlocks it and returns the connection to the pool.
//
// If the process dies while holding the lock, PostgreSQL drops the lock when
// the connection closes, so a crash never leaves the lock stuck.
func Acquire(ctx context.Context, db *sql.DB, key int64, timeout time.Duration) (release func() error, err error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("migration lock timeout must be positive (got %s)", timeout)
	}

	lockCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := db.Conn(lockCtx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(lockCtx.Err(), context.DeadlineExceeded) {
			return nil, ErrLockTimeout
		}
		return nil, fmt.Errorf("acquire migration connection: %w", err)
	}

	if _, err := conn.ExecContext(lockCtx, "SELECT pg_advisory_lock($1)", key); err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(lockCtx.Err(), context.DeadlineExceeded) {
			return nil, ErrLockTimeout
		}
		return nil, fmt.Errorf("acquire migration advisory lock: %w", err)
	}

	release = func() error {
		defer conn.Close()
		var unlocked bool
		if err := conn.QueryRowContext(context.Background(), "SELECT pg_advisory_unlock($1)", key).Scan(&unlocked); err != nil {
			return fmt.Errorf("release migration advisory lock: %w", err)
		}
		if !unlocked {
			return fmt.Errorf("migration advisory lock %d was not held by this session", key)
		}
		return nil
	}
	return release, nil
}
