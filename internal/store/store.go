// Package store persists captures, records, trust anchors, verification
// paths and diagnosis snapshots in SQLite using the pure-Go driver
// modernc.org/sqlite (CGO-free, offline-buildable).
package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Store wraps the SQLite handle and the prepared schema version.
type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the SQLite database at path and runs the
// schema migration.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// modernc.org/sqlite defaults to a single writer; explicit busy timeout
	// keeps concurrent API writes from failing immediately.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout=5000;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("set busy timeout: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying handle for tests.
func (s *Store) DB() *sql.DB { return s.db }

// migrate creates the schema idempotently. All tables use INTEGER PRIMARY KEY
// so rows are stable across re-open; UNIQUE constraints encode the business
// invariants (capture fingerprint, per-capture record identities).
func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS captures (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			label TEXT NOT NULL,
			source TEXT NOT NULL,
			query_name TEXT NOT NULL,
			query_type TEXT NOT NULL,
			state TEXT NOT NULL,
			clock_skew_seconds INTEGER NOT NULL DEFAULT 0,
			fingerprint TEXT NOT NULL UNIQUE,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			capture_id INTEGER NOT NULL REFERENCES captures(id),
			name TEXT NOT NULL,
			type TEXT NOT NULL,
			ttl INTEGER NOT NULL,
			rdata TEXT NOT NULL,
			signer TEXT NOT NULL DEFAULT '',
			inception INTEGER NOT NULL DEFAULT 0,
			expiration INTEGER NOT NULL DEFAULT 0,
			state TEXT NOT NULL,
			UNIQUE(capture_id, name, type, rdata)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_records_capture ON records(capture_id);`,
		`CREATE INDEX IF NOT EXISTS idx_records_name ON records(name);`,
		`CREATE TABLE IF NOT EXISTS anchors (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			capture_id INTEGER NOT NULL REFERENCES captures(id),
			zone TEXT NOT NULL,
			key_tag INTEGER NOT NULL,
			algorithm INTEGER NOT NULL,
			public_key TEXT NOT NULL,
			active INTEGER NOT NULL DEFAULT 1,
			added_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_anchors_capture ON anchors(capture_id);`,
		`CREATE TABLE IF NOT EXISTS proof_paths (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			capture_id INTEGER NOT NULL REFERENCES captures(id),
			chain_state TEXT NOT NULL,
			verdict TEXT NOT NULL,
			payload TEXT NOT NULL,
			checked_at TEXT NOT NULL,
			UNIQUE(capture_id)
		);`,
		`CREATE TABLE IF NOT EXISTS snapshots (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			capture_id INTEGER NOT NULL REFERENCES captures(id),
			state TEXT NOT NULL,
			title TEXT NOT NULL,
			verdict TEXT NOT NULL,
			chain_state TEXT NOT NULL,
			skew_basis INTEGER NOT NULL DEFAULT 0,
			evidence_digest TEXT NOT NULL,
			published_at TEXT NOT NULL,
			superseded_at TEXT
		);`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_capture ON snapshots(capture_id);`,
		`CREATE TABLE IF NOT EXISTS evidence (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			capture_id INTEGER NOT NULL REFERENCES captures(id),
			kind TEXT NOT NULL,
			owner TEXT NOT NULL,
			record_type TEXT NOT NULL,
			detail TEXT NOT NULL,
			resolved INTEGER NOT NULL DEFAULT 0
		);`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}
