package authsqlite

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tpyle/auth/v2"
)

func TestKeyRoundTrip(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		local := time.FixedZone("UTC+5", 5*3600)
		keys := map[uuid.UUID]*auth.VerificationKey{}
		for _, k := range []*auth.VerificationKey{
			newKey(t, baseTime, baseTime.Add(48*time.Hour)),
			newKey(t, baseTime.Add(time.Hour), time.Time{}), // never expires
			newKey(t, baseTime.In(local), baseTime.Add(time.Hour).In(local)),
			newMLDSAKey(t, mldsa.MLDSA44(), baseTime, baseTime.Add(48*time.Hour)),
			newMLDSAKey(t, mldsa.MLDSA65(), baseTime, time.Time{}),
			newMLDSAKey(t, mldsa.MLDSA87(), baseTime, time.Time{}), // the largest
		} {
			if err := s.StoreKey(ctx, k); err != nil {
				t.Fatalf("StoreKey: %v", err)
			}
			keys[k.ID] = k
		}

		got, err := s.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		if len(got) != len(keys) {
			t.Fatalf("ListKeys returned %d keys, want %d", len(got), len(keys))
		}
		for _, g := range got {
			want, ok := keys[g.ID]
			if !ok {
				t.Fatalf("unexpected key %s", g.ID)
			}
			if pub, ok := g.Key().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(want.Key()) {
				t.Errorf("key %s: public key differs", g.ID)
			}
			if g.Algorithm() != want.Algorithm() {
				t.Errorf("key %s: algorithm = %q, want %q", g.ID, g.Algorithm(), want.Algorithm())
			}
			if !g.CreatedAt.Equal(want.CreatedAt) {
				t.Errorf("key %s: CreatedAt = %v, want %v", g.ID, g.CreatedAt, want.CreatedAt)
			}
			if !g.ExpiresAt.Equal(want.ExpiresAt) || g.ExpiresAt.IsZero() != want.ExpiresAt.IsZero() {
				t.Errorf("key %s: ExpiresAt = %v, want %v", g.ID, g.ExpiresAt, want.ExpiresAt)
			}
		}
	})
}

func TestListKeysEmpty(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		got, err := s.ListKeys(context.Background())
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("ListKeys returned %d keys, want 0", len(got))
		}
	})
}

func TestStoreKeyErrors(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		noPub := &auth.VerificationKey{ID: uuid.New(), CreatedAt: baseTime}
		if err := s.StoreKey(ctx, noPub); err == nil {
			t.Error("StoreKey accepted a key without a public key")
		}
		k := newKey(t, baseTime, time.Time{})
		if err := s.StoreKey(ctx, k); err != nil {
			t.Fatal(err)
		}
		if err := s.StoreKey(ctx, k); err == nil {
			t.Error("StoreKey accepted a duplicate ID")
		}
		if n := countRows(t, db, "auth_signing_keys"); n != 1 {
			t.Errorf("keys = %d, want 1", n)
		}
	})
}

func insertKey(t *testing.T, db *sql.DB, id string, der []byte) {
	t.Helper()
	mustExec(t, db, `INSERT INTO auth_signing_keys (id, public_key, created_at) VALUES (?, ?, ?)`,
		id, der, baseTime.UnixMicro())
}

func TestListKeysRejectsCorruptRows(t *testing.T) {
	good := func(t *testing.T) []byte {
		der, err := newKey(t, baseTime, time.Time{}).MarshalPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	tests := []struct {
		name string
		id   string
		der  func(t *testing.T) []byte
	}{
		{"bad id", "not-a-uuid", good},
		{"bad public key", uuid.NewString(), func(*testing.T) []byte { return []byte("garbage") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
				insertKey(t, db, tt.id, tt.der(t))
				if _, err := s.ListKeys(context.Background()); err == nil {
					t.Fatal("ListKeys accepted a corrupt row")
				}
			})
		})
	}
}

// A key only a newer version of auth understands must not hide the others.
func TestListKeysSkipsUnsupportedKeys(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		insertKey(t, db, uuid.NewString(), der)
		k := newKey(t, baseTime, time.Time{})
		if err := s.StoreKey(ctx, k); err != nil {
			t.Fatal(err)
		}
		got, err := s.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		if len(got) != 1 || got[0].ID != k.ID {
			t.Errorf("ListKeys returned %d keys, want only the supported one", len(got))
		}
	})
}

func TestDeleteKeys(t *testing.T) {
	forEachBackend(t, func(t *testing.T, s *Store, db *sql.DB) {
		ctx := context.Background()
		var ids []uuid.UUID
		for range 4 {
			k := newKey(t, baseTime, baseTime.Add(time.Hour))
			if err := s.StoreKey(ctx, k); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, k.ID)
		}

		if err := s.DeleteKeys(ctx, nil); err != nil {
			t.Fatalf("DeleteKeys(nil): %v", err)
		}
		if err := s.DeleteKeys(ctx, []uuid.UUID{}); err != nil {
			t.Fatalf("DeleteKeys(empty): %v", err)
		}
		// Missing IDs are ignored, existing ones deleted.
		if err := s.DeleteKeys(ctx, []uuid.UUID{ids[0], uuid.New(), ids[2]}); err != nil {
			t.Fatalf("DeleteKeys: %v", err)
		}
		// Deleting already-deleted keys again is not an error.
		if err := s.DeleteKeys(ctx, []uuid.UUID{ids[0]}); err != nil {
			t.Fatalf("DeleteKeys again: %v", err)
		}

		got, err := s.ListKeys(ctx)
		if err != nil {
			t.Fatal(err)
		}
		left := map[uuid.UUID]bool{}
		for _, k := range got {
			left[k.ID] = true
		}
		if len(left) != 2 || !left[ids[1]] || !left[ids[3]] {
			t.Fatalf("remaining keys = %v, want %s and %s", left, ids[1], ids[3])
		}

		// Either all of the keys are deleted or none.
		restore := failOn(t, db, "DELETE", "auth_signing_keys WHEN OLD.id = '"+ids[3].String()+"'")
		if err := s.DeleteKeys(ctx, []uuid.UUID{ids[1], ids[3]}); err == nil {
			t.Error("DeleteKeys succeeded despite the injected failure")
		}
		restore()
		if n := countRows(t, db, "auth_signing_keys"); n != 2 {
			t.Errorf("rows after a failed delete = %d, want 2", n)
		}
	})
}

func TestKeyMethodsReportDatabaseErrors(t *testing.T) {
	s := brokenStore(t)
	ctx := context.Background()
	if err := s.StoreKey(ctx, newKey(t, baseTime, time.Time{})); err == nil {
		t.Error("StoreKey succeeded on a closed database")
	}
	if _, err := s.ListKeys(ctx); err == nil {
		t.Error("ListKeys succeeded on a closed database")
	}
	if err := s.DeleteKeys(ctx, []uuid.UUID{uuid.New()}); err == nil {
		t.Error("DeleteKeys succeeded on a closed database")
	}
}
