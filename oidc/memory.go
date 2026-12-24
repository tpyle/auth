package oidc

import (
	"bytes"
	"context"
	"maps"
	"sync"
	"time"
)

// Interface checks.
var (
	_ IdentityStore = (*MemoryIdentityStore)(nil)
	_ LoginStore    = (*MemoryLoginStore)(nil)
)

type identityKey struct{ issuer, externalID string }

// MemoryIdentityStore is an in-memory [IdentityStore] for tests and
// examples. Its contents are lost when the process exits.
type MemoryIdentityStore struct {
	mu         sync.RWMutex
	identities map[identityKey]Identity
}

// NewMemoryIdentityStore returns an empty [MemoryIdentityStore].
func NewMemoryIdentityStore() *MemoryIdentityStore {
	return &MemoryIdentityStore{identities: map[identityKey]Identity{}}
}

// LookupIdentity implements [IdentityStore].
func (s *MemoryIdentityStore) LookupIdentity(_ context.Context, issuer, externalID string) (Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.identities[identityKey{issuer, externalID}]
	if !ok {
		return Identity{}, ErrIdentityNotFound
	}
	return id, nil
}

// CreateIdentity implements [IdentityStore].
func (s *MemoryIdentityStore) CreateIdentity(_ context.Context, id Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := identityKey{id.Issuer, id.ExternalID}
	if _, ok := s.identities[k]; ok {
		return ErrIdentityExists
	}
	s.identities[k] = id
	return nil
}

// ListIdentities implements [IdentityStore].
func (s *MemoryIdentityStore) ListIdentities(_ context.Context, subject string) ([]Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Identity
	for _, id := range s.identities {
		if id.Subject == subject {
			out = append(out, id)
		}
	}
	return out, nil
}

// DeleteIdentity implements [IdentityStore].
func (s *MemoryIdentityStore) DeleteIdentity(_ context.Context, subject, issuer, externalID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := identityKey{issuer, externalID}
	if id, ok := s.identities[k]; !ok || id.Subject != subject {
		return ErrIdentityNotFound
	}
	delete(s.identities, k)
	return nil
}

// MemoryLoginStore is an in-memory [LoginStore]. It is the default when [New]
// is not given one, and is meant for development and single-instance
// deployments: a login can only be finished by the process that began it. It
// has no size limit, so rate-limit the endpoint that calls
// [Client.BeginLogin] (as with any LoginStore, since it needs no
// authentication).
type MemoryLoginStore struct {
	mu     sync.Mutex
	logins map[string]memoryLogin
}

type memoryLogin struct {
	data      []byte
	expiresAt time.Time
}

// NewMemoryLoginStore returns an empty [MemoryLoginStore].
func NewMemoryLoginStore() *MemoryLoginStore {
	return &MemoryLoginStore{logins: map[string]memoryLogin{}}
}

// SaveLogin implements [LoginStore]. Logins that expired before the
// wall-clock time are deleted on each call, so abandoned logins do not
// accumulate.
func (s *MemoryLoginStore) SaveLogin(_ context.Context, key string, data []byte, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(s.logins, func(_ string, l memoryLogin) bool { return now.After(l.expiresAt) })
	s.logins[key] = memoryLogin{data: bytes.Clone(data), expiresAt: expiresAt}
	return nil
}

// ConsumeLogin implements [LoginStore].
func (s *MemoryLoginStore) ConsumeLogin(_ context.Context, key string, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.logins[key]
	if !ok {
		return nil, ErrLoginNotFound
	}
	delete(s.logins, key)
	if !now.Before(l.expiresAt) {
		return nil, ErrLoginNotFound
	}
	return l.data, nil
}

// Len returns the number of stored logins, including expired ones not yet
// deleted.
func (s *MemoryLoginStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.logins)
}
