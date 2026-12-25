package authsqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/tpyle/auth/v2"
)

func TestLookupPasswordHash(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		if err := s.CreateUser(ctx, "alice", "hash-a"); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateUser(ctx, "bob", "hash-b"); err != nil {
			t.Fatal(err)
		}

		tests := []struct {
			name     string
			username string
			want     string
			wantErr  error
		}{
			{"existing user", "alice", "hash-a", nil},
			{"other user", "bob", "hash-b", nil},
			{"unknown user", "carol", "", auth.ErrUserNotFound},
			{"empty username", "", "", auth.ErrUserNotFound},
			{"case sensitive", "ALICE", "", auth.ErrUserNotFound},
			{"sql metacharacters", "alice' OR '1'='1", "", auth.ErrUserNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got, err := s.LookupPasswordHash(ctx, tt.username)
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if got != tt.want {
					t.Errorf("hash = %q, want %q", got, tt.want)
				}
			})
		}
	})
}

func TestSetPasswordHash(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		if err := s.SetPasswordHash(ctx, "alice", "first"); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := s.SetPasswordHash(ctx, "alice", "second"); err != nil {
			t.Fatalf("replace: %v", err)
		}
		if err := s.SetPasswordHash(ctx, "bob", "other"); err != nil {
			t.Fatalf("create bob: %v", err)
		}
		// Setting the same hash again is a no-op update, not a duplicate insert.
		if err := s.SetPasswordHash(ctx, "bob", "other"); err != nil {
			t.Fatalf("same hash: %v", err)
		}
		if got, _ := s.LookupPasswordHash(ctx, "alice"); got != "second" {
			t.Errorf("alice hash = %q, want second", got)
		}
		if got, _ := s.LookupPasswordHash(ctx, "bob"); got != "other" {
			t.Errorf("bob hash = %q, want other", got)
		}
		if n := countRows(t, db, "auth_users"); n != 2 {
			t.Errorf("users = %d, want 2", n)
		}
	})
}

func TestCreateUser(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		if err := s.CreateUser(ctx, "alice", "first"); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := s.CreateUser(ctx, "alice", "second"); !errors.Is(err, ErrUserExists) {
			t.Fatalf("duplicate: err = %v, want ErrUserExists", err)
		}
		if err := s.CreateUser(ctx, "bob", "other"); err != nil {
			t.Fatalf("create bob: %v", err)
		}
		if got, _ := s.LookupPasswordHash(ctx, "alice"); got != "first" {
			t.Errorf("alice hash = %q, want first (not replaced)", got)
		}
		if n := countRows(t, db, "auth_users"); n != 2 {
			t.Errorf("users = %d, want 2", n)
		}
	})
}

// TestConcurrentUserCreation checks that racing calls for a new username
// neither create duplicates nor fail on the unique index.
func TestConcurrentUserCreation(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		const callers = 8
		for round := range 5 {
			setName, createName := fmt.Sprintf("set%d", round), fmt.Sprintf("create%d", round)
			setErrs := make([]error, callers)
			createErrs := make([]error, callers)
			var wg sync.WaitGroup
			for i := range callers {
				wg.Go(func() { setErrs[i] = s.SetPasswordHash(ctx, setName, fmt.Sprintf("hash%d", i)) })
				wg.Go(func() { createErrs[i] = s.CreateUser(ctx, createName, fmt.Sprintf("hash%d", i)) })
			}
			wg.Wait()

			for _, err := range setErrs {
				if err != nil {
					t.Fatalf("SetPasswordHash: %v", err)
				}
			}
			created := 0
			for _, err := range createErrs {
				switch {
				case err == nil:
					created++
				case !errors.Is(err, ErrUserExists):
					t.Fatalf("CreateUser: %v", err)
				}
			}
			if created != 1 {
				t.Fatalf("%d CreateUser calls succeeded, want 1", created)
			}
		}
		if n := countRows(t, db, "auth_users"); n != 10 {
			t.Errorf("users = %d, want 10", n)
		}
	})
}

func TestUpdatePasswordHash(t *testing.T) {
	tests := []struct {
		name     string
		username string
		oldHash  string
		want     string
	}{
		{"matching old hash", "alice", "old", "new"},
		{"stale old hash", "alice", "stale", "old"},
		{"unknown user", "nobody", "old", "old"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
				ctx := context.Background()
				if err := s.SetPasswordHash(ctx, "alice", "old"); err != nil {
					t.Fatal(err)
				}
				if err := s.UpdatePasswordHash(ctx, tt.username, tt.oldHash, "new"); err != nil {
					t.Fatalf("UpdatePasswordHash: %v", err)
				}
				if got, _ := s.LookupPasswordHash(ctx, "alice"); got != tt.want {
					t.Errorf("hash = %q, want %q", got, tt.want)
				}
				if n := countRows(t, db, "auth_users"); n != 1 {
					t.Errorf("users = %d, want 1", n)
				}
			})
		})
	}
}

func TestUserMethodsReportDatabaseErrors(t *testing.T) {
	s := brokenStore(t)
	ctx := context.Background()
	_, err := s.LookupPasswordHash(ctx, "alice")
	if err == nil || errors.Is(err, auth.ErrUserNotFound) {
		t.Errorf("LookupPasswordHash err = %v, want a non-not-found error", err)
	}
	if err := s.UpdatePasswordHash(ctx, "alice", "a", "b"); err == nil {
		t.Error("UpdatePasswordHash succeeded on a closed database")
	}
	if err := s.SetPasswordHash(ctx, "alice", "a"); err == nil {
		t.Error("SetPasswordHash succeeded on a closed database")
	}
	if err := s.CreateUser(ctx, "alice", "a"); err == nil || errors.Is(err, ErrUserExists) {
		t.Errorf("CreateUser err = %v, want a database error", err)
	}
	if err := s.Migrate(ctx); err == nil {
		t.Error("Migrate succeeded on a closed database")
	}
}

func TestContextIsPassedOn(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := s.LookupPasswordHash(ctx, "alice"); !errors.Is(err, context.Canceled) {
			t.Errorf("LookupPasswordHash err = %v, want context.Canceled", err)
		}
		if _, err := s.ListKeys(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("ListKeys err = %v, want context.Canceled", err)
		}
	})
}

func TestOptions(t *testing.T) {
	s := New(nil)
	if got := len(s.Options()); got != 3 {
		t.Fatalf("len(Options()) = %d, want 3", got)
	}
}
