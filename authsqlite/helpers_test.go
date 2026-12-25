package authsqlite

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
	"github.com/tpyle/auth/v2"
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
func brokenStore(t *testing.T) *Store {
	t.Helper()
	db := backends[0].open(t)
	s := New(db)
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

func newKey(t *testing.T, createdAt, expiresAt time.Time) *auth.VerificationKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	return &auth.VerificationKey{ID: uuid.New(), PublicKey: &priv.PublicKey, CreatedAt: createdAt, ExpiresAt: expiresAt}
}

func newMLDSAKey(t *testing.T, params mldsa.Parameters, createdAt, expiresAt time.Time) *auth.VerificationKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("encoding key: %v", err)
	}
	k := &auth.VerificationKey{ID: uuid.New(), CreatedAt: createdAt, ExpiresAt: expiresAt}
	if err := k.UnmarshalPublicKey(der); err != nil {
		t.Fatalf("decoding key: %v", err)
	}
	return k
}

// baseTime is a fixed instant with microsecond precision, which the store
// keeps exactly.
var baseTime = time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)

// loginRecord returns the first record of a new family.
func loginRecord(subject string, issuedAt time.Time, ttl time.Duration) auth.RefreshTokenRecord {
	return auth.RefreshTokenRecord{
		ID:        uuid.New(),
		FamilyID:  uuid.New(),
		Subject:   subject,
		IssuedAt:  issuedAt,
		ExpiresAt: issuedAt.Add(ttl),
	}
}

// childRecord returns a record that replaces parent in its family.
func childRecord(parent auth.RefreshTokenRecord, issuedAt time.Time, ttl time.Duration) auth.RefreshTokenRecord {
	return auth.RefreshTokenRecord{
		ID:        uuid.New(),
		ParentID:  parent.ID,
		FamilyID:  parent.FamilyID,
		Subject:   parent.Subject,
		IssuedAt:  issuedAt,
		ExpiresAt: issuedAt.Add(ttl),
	}
}

func mustCreate(t *testing.T, s *Store, rec auth.RefreshTokenRecord) {
	t.Helper()
	if err := s.CreateRefreshToken(context.Background(), rec); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
}
