package passkeysqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	_ "modernc.org/sqlite"
)

// backend opens a new, empty database for one test.
type backend struct {
	name string
	open func(t *testing.T) *sql.DB
}

// backends covers each driver with its default transaction mode, and both
// ways SQLite locks: WAL and the default rollback journal.
var backends = []backend{
	{"modernc", func(t *testing.T) *sql.DB {
		return openFile(t, "sqlite", "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
	}},
	{"mattn", func(t *testing.T) *sql.DB {
		return openFile(t, "sqlite3", "_busy_timeout=10000&_journal_mode=WAL")
	}},
	{"mattn rollback journal", func(t *testing.T) *sql.DB {
		return openFile(t, "sqlite3", "_busy_timeout=10000")
	}},
}

func openFile(t *testing.T, driver, params string) *sql.DB {
	t.Helper()
	db, err := sql.Open(driver, "file:"+filepath.Join(t.TempDir(), "auth.db")+"?"+params)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// forEachBackend runs fn as a subtest with a migrated database of every
// backend.
func forEachBackend(t *testing.T, fn func(t *testing.T, s *Store, db *sql.DB)) {
	t.Helper()
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			s := New(db)
			if err := s.Migrate(context.Background()); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			fn(t, s, db)
		})
	}
}

// brokenStore returns a migrated store whose database is closed, so every
// query fails.
func brokenStore(t *testing.T, opts ...Option) *Store {
	t.Helper()
	db := backends[0].open(t)
	s := New(db, opts...)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("closing database: %v", err)
	}
	return s
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func countRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("counting rows of %s: %v", table, err)
	}
	return n
}

// failOn makes every op (INSERT, UPDATE or DELETE) that would change a row of
// table fail, to reach error paths after a transaction's first statement has
// succeeded. The returned function removes the failure.
func failOn(t *testing.T, db *sql.DB, op, table string) (restore func()) {
	t.Helper()
	mustExec(t, db, fmt.Sprintf(
		`CREATE TRIGGER test_fail BEFORE %s ON %s BEGIN SELECT RAISE(ABORT, 'injected failure'); END`, op, table))
	return func() { mustExec(t, db, `DROP TRIGGER test_fail`) }
}

// baseTime is a fixed instant with microsecond precision, which the store
// keeps exactly.
var baseTime = time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)

// fakeClock is a settable clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}
