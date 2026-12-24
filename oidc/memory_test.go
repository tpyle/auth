package oidc

import (
	"errors"
	"testing"
	"time"
)

func TestMemoryIdentityStore(t *testing.T) {
	ctx, s := t.Context(), NewMemoryIdentityStore()
	id := Identity{Issuer: "i", ExternalID: "x", Subject: "alice"}
	if err := s.CreateIdentity(ctx, id); err != nil {
		t.Fatal(err)
	}
	dup := id
	dup.Subject = "bob"
	if err := s.CreateIdentity(ctx, dup); !errors.Is(err, ErrIdentityExists) {
		t.Errorf("duplicate: %v", err)
	}
	for _, k := range [][2]string{{"i", "X"}, {"I", "x"}, {"x", "i"}} {
		if _, err := s.LookupIdentity(ctx, k[0], k[1]); !errors.Is(err, ErrIdentityNotFound) {
			t.Errorf("LookupIdentity%v: %v", k, err)
		}
	}
	if ids, err := s.ListIdentities(ctx, "bob"); err != nil || len(ids) != 0 {
		t.Errorf("bob's = %v, %v", ids, err)
	}
	if err := s.DeleteIdentity(ctx, "alice", "i", "nope"); !errors.Is(err, ErrIdentityNotFound) {
		t.Errorf("deleting unknown: %v", err)
	}
}

func TestMemoryLoginStore(t *testing.T) {
	ctx, s, now := t.Context(), NewMemoryLoginStore(), time.Now()
	data := []byte("data")
	if err := s.SaveLogin(ctx, "a", data, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	data[0] = 'X'
	if got, err := s.ConsumeLogin(ctx, "a", now); err != nil || string(got) != "data" {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := s.ConsumeLogin(ctx, "a", now); !errors.Is(err, ErrLoginNotFound) {
		t.Errorf("second consume: %v", err)
	}
	_ = s.SaveLogin(ctx, "b", nil, now.Add(time.Minute))
	if _, err := s.ConsumeLogin(ctx, "b", now.Add(time.Minute)); !errors.Is(err, ErrLoginNotFound) {
		t.Errorf("at expiry: %v", err)
	}
	_ = s.SaveLogin(ctx, "old", nil, now.Add(-time.Minute))
	_ = s.SaveLogin(ctx, "new", nil, now.Add(time.Minute))
	if s.Len() != 1 {
		t.Errorf("Len = %d, want 1 after purging", s.Len())
	}
}
