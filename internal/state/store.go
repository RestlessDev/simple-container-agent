// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Sentinel errors returned by the typed methods.
var (
	ErrNotFound = errors.New("state: not found")
	ErrConflict = errors.New("state: conflict")
)

// Store is the state database. It uses exactly one SQLite connection
// (SetMaxOpenConns(1)) so SQLITE_BUSY is impossible within the process.
type Store struct {
	db  *sql.DB
	clk sys.Clock
}

// Open creates (or opens) the database at path, applies pending migrations,
// and returns a ready Store. The file is created 0600 and its parent
// directory 0700.
//
// First-boot callers (the systemd service and `scagent doctor` both boot
// on a fresh install) are serialized by an exclusive flock on
// <path>.lock held across the connect + migrate section: journal-mode
// switching and migration DDL must not race between two fresh opens.
// The flock is released before the Store is handed back, so a running
// agent does not block the doctor.
func Open(ctx context.Context, path string, clk sys.Clock) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("state: create parent dir: %w", err)
	}
	// #nosec G304 -- path is the fixed state-db path from the caller.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state: create db file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	unlock, err := lockDB(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	dsn := "file:" + path +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("state: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: ping: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, clk: clk}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// WithTx runs fn inside a transaction: commit on nil, rollback on error,
// rollback and re-panic on panic. Inside fn, use only the *Tx methods;
// calling a *Store method would deadlock the single connection.
func (s *Store) WithTx(ctx context.Context, fn func(tx *Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	t := &Tx{tx: tx, clk: s.clk}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(t); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// querier is the minimal query surface shared by *sql.DB and *sql.Tx.
// Every typed method is implemented once on *Tx (the shared
// implementation); *Store methods wrap it in WithTx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var _ querier = (*sql.DB)(nil)
var _ querier = (*sql.Tx)(nil)

// isUniqueViolation reports whether err is a UNIQUE constraint failure from
// modernc.org/sqlite. Mapping happens only inside this package; callers use
// errors.Is(err, ErrConflict).
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// wrapErr maps driver errors to the package sentinels.
func wrapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}
