package passkeysqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
)

func schemaVersion(t *testing.T, db *sql.DB) int {
	t.Helper()
	var v int
	if err := db.QueryRowContext(context.Background(), `SELECT version FROM auth_passkey_schema`).Scan(&v); err != nil {
		t.Fatalf("reading schema version: %v", err)
	}
	return v
}

func TestMigrateIsIdempotent(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		if _, err := s.EnsureUser(ctx, "alice", "", ""); err != nil {
			t.Fatal(err)
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatalf("second Migrate: %v", err)
		}
		if v := schemaVersion(t, db); v != len(migrations) {
			t.Errorf("version = %d, want %d", v, len(migrations))
		}
		if got, err := s.LookupUser(ctx, "alice"); err != nil {
			t.Errorf("user after second Migrate = %+v, %v", got, err)
		}
	})
}

func TestConcurrentMigrate(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			// Switch the new file to WAL mode first; see Migrate.
			if err := db.PingContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			mustExec(t, db, `PRAGMA user_version = 1`)
			s := New(db)
			errs := make([]error, 8)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Go(func() { errs[i] = s.Migrate(context.Background()) })
			}
			wg.Wait()
			if err := errors.Join(errs...); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
		})
	}
}

// A table of another origin, such as passkeygorm's, must not be used or changed.
func TestMigrateRejectsForeignTables(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			mustExec(t, db, `CREATE TABLE auth_passkey_ceremonies (id text PRIMARY KEY, expires_at datetime)`)
			err := New(db).Migrate(context.Background())
			if err == nil || !strings.Contains(err.Error(), "auth_passkey_ceremonies") {
				t.Fatalf("err = %v, want one naming the table", err)
			}
			// The tables created before the conflict are rolled back.
			var n int
			if err := db.QueryRowContext(context.Background(),
				`SELECT count(*) FROM sqlite_schema WHERE name = 'auth_passkey_users'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Error("auth_passkey_users was created by a failed migration")
			}
		})
	}
}

func TestMigrateRejectsUnknownVersions(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		for _, v := range []int{len(migrations) + 1, -1} {
			mustExec(t, db, `UPDATE auth_passkey_schema SET version = ?`, v)
			if err := s.Migrate(context.Background()); err == nil {
				t.Errorf("version %d accepted", v)
			}
			if got := schemaVersion(t, db); got != v {
				t.Errorf("version changed from %d to %d", v, got)
			}
		}
	})
}
