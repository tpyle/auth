package auth

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

const (
	// keyRetentionMargin is added to a key's expiry to absorb small delays in
	// rotation, so tokens signed just before a late rotation stay verifiable.
	keyRetentionMargin = 5 * time.Minute
	// rotationRetryDelay is how soon a failed rotation step is retried.
	rotationRetryDelay = time.Minute
	// keyRefreshMinInterval rate-limits reloads of the key set, so tokens
	// with random unknown key IDs cannot flood the KeyStore.
	keyRefreshMinInterval = time.Second
	// keyWithdrawTimeout bounds the removal of a key the store cannot read back.
	keyWithdrawTimeout = 5 * time.Second
)

// signingKey is a private key this process signs with, now or later.
type signingKey struct {
	id      uuid.UUID
	alg     *algorithmSpec
	private crypto.Signer
	// signUntil is the end of the key's planned signing window; zero means
	// unlimited. The stored ExpiresAt covers tokens signed up to
	// keyRetentionMargin after it.
	signUntil time.Time
	// expiresAt mirrors the stored VerificationKey.ExpiresAt.
	expiresAt time.Time
}

// usable reports whether tokens signed at now are covered by the key's
// stored expiry.
func (k *signingKey) usable(now time.Time) bool {
	return k.signUntil.IsZero() || !now.After(k.signUntil.Add(keyRetentionMargin))
}

// keyManager owns this process's signing keys and rotates them, and resolves
// verification keys from an in-memory copy of the KeyStore's key set.
//
// With rotation enabled, the key that will sign next is generated and stored
// one rotation interval before it is used, so other instances and JWKS
// consumers learn about it well before any token carries its ID.
type keyManager struct {
	s       *settings
	current atomic.Pointer[signingKey]

	rotMu sync.Mutex
	next  *signingKey // guarded by rotMu; nil if not yet generated

	refreshMu   sync.Mutex // serializes reloads of known
	mu          sync.RWMutex
	known       map[uuid.UUID]*VerificationKey // guarded by mu
	fetchedAt   time.Time                      // guarded by mu; zero = never
	lastAttempt time.Time                      // guarded by mu
	lastErr     error                          // guarded by mu; result of lastAttempt
}

// newKeyManager creates and stores the first signing key and, if rotation is
// enabled, the next one.
func newKeyManager(ctx context.Context, s *settings) (*keyManager, error) {
	km := &keyManager{s: s, known: map[uuid.UUID]*VerificationKey{}}
	now := s.now()
	cur, err := km.generate(ctx, now)
	if err != nil {
		return nil, err
	}
	if err := km.checkReadable(ctx, cur); err != nil {
		return nil, err
	}
	km.current.Store(cur)
	if s.KeyRotationInterval > 0 {
		if err := km.ensureNext(ctx, now.Add(s.KeyRotationInterval)); err != nil {
			return nil, err
		}
	}
	if err := km.cleanup(ctx); err != nil {
		s.logger.WarnContext(ctx, "auth: removing expired signing keys", "error", err)
	}
	return km, nil
}

// checkReadable reports whether the store can read back k, which was just
// stored. Stores written before other algorithms were supported fail to
// decode anything but ES256 keys, and often fail ListKeys as a whole, which
// would break every instance sharing the store. If so, k is deleted again.
//
// ES256 keys are not checked: every store can read them, and New does not
// otherwise depend on ListKeys.
func (km *keyManager) checkReadable(ctx context.Context, k *signingKey) error {
	if k.alg.name == AlgorithmES256 {
		return nil
	}
	keys, err := km.s.keyStore.ListKeys(ctx)
	if err == nil {
		i := slices.IndexFunc(keys, func(vk *VerificationKey) bool { return vk != nil && vk.ID == k.id })
		if i < 0 {
			// The store may skip keys it cannot decode, or may just read from
			// a replica that lags behind.
			km.s.logger.WarnContext(ctx, "auth: KeyStore does not list the signing key just stored; other instances may be unable to verify its tokens",
				"key", k.id, "algorithm", k.alg.name)
			return nil
		}
		if specForKey(keys[i].Key()) == k.alg {
			return nil
		}
		err = errors.New("its public key is missing or of another kind")
	}
	err = fmt.Errorf("auth: KeyStore cannot read back an %s key (it must decode keys with VerificationKey.UnmarshalPublicKey): %w", k.alg.name, err)

	// Even if ctx has just ended, don't leave the key behind.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyWithdrawTimeout)
	defer cancel()
	if delErr := km.s.keyStore.DeleteKeys(ctx, []uuid.UUID{k.id}); delErr != nil {
		err = errors.Join(err, fmt.Errorf("auth: deleting unreadable key %s: %w", k.id, delErr))
	}
	return err
}

// generate creates a key that will start signing at activatesAt and stores
// its public half.
func (km *keyManager) generate(ctx context.Context, activatesAt time.Time) (*signingKey, error) {
	alg := km.s.signingAlgorithm().spec()
	priv, err := alg.generate()
	if err != nil {
		return nil, fmt.Errorf("auth: generating signing key: %w", err)
	}
	vk := &VerificationKey{
		ID:        uuid.New(),
		CreatedAt: km.s.now(),
	}
	vk.setKey(priv.Public())
	var signUntil time.Time
	if km.s.KeyRotationInterval > 0 {
		signUntil = activatesAt.Add(km.s.KeyRotationInterval)
		// Separate Adds: summing large durations first could overflow.
		vk.ExpiresAt = signUntil.Add(km.s.maxTokenTTL()).Add(keyRetentionMargin).Add(km.s.Leeway)
	}
	if err := km.s.keyStore.StoreKey(ctx, vk); err != nil {
		return nil, fmt.Errorf("auth: storing signing key: %w", err)
	}
	km.mu.Lock()
	km.known[vk.ID] = vk
	km.mu.Unlock()
	return &signingKey{id: vk.ID, alg: alg, private: priv, signUntil: signUntil, expiresAt: vk.ExpiresAt}, nil
}

// ensureNext generates and stores the next key if there is none yet.
func (km *keyManager) ensureNext(ctx context.Context, activatesAt time.Time) error {
	km.rotMu.Lock()
	defer km.rotMu.Unlock()
	if km.next != nil {
		return nil
	}
	k, err := km.generate(ctx, activatesAt)
	if err != nil {
		return err
	}
	km.next = k
	return nil
}

// rotate starts signing with the next key. If none was pre-generated (because
// storing it failed), or its signing window has already passed (because
// rotation ran very late), a fresh key is generated and stored first. Storing
// always happens before signing, so no token is issued before other
// instances can look up its key.
func (km *keyManager) rotate(ctx context.Context) error {
	km.rotMu.Lock()
	defer km.rotMu.Unlock()
	return km.rotateLocked(ctx)
}

func (km *keyManager) rotateLocked(ctx context.Context) error {
	now := km.s.now()
	next := km.next
	if next == nil || !next.usable(now) {
		var err error
		if next, err = km.generate(ctx, now); err != nil {
			return err
		}
	}
	km.current.Store(next)
	km.next = nil
	return nil
}

// signer returns the key to sign with now. Normally that is the current key,
// but if the rotation loop has fallen behind (for example because the process
// was suspended) the current key may be past its window, and signing with it
// would produce tokens that outlive its stored expiry. In that case it rotates
// first, and fails rather than sign with a key that is no longer covered.
func (km *keyManager) signer(ctx context.Context) (*signingKey, error) {
	if k := km.current.Load(); k.usable(km.s.now()) {
		return k, nil
	}
	km.rotMu.Lock()
	defer km.rotMu.Unlock()
	if k := km.current.Load(); k.usable(km.s.now()) {
		return k, nil // another goroutine rotated while we waited
	}
	if err := km.rotateLocked(ctx); err != nil {
		return nil, fmt.Errorf("auth: signing key expired and rotation failed: %w", err)
	}
	return km.current.Load(), nil
}

// cleanup deletes expired keys from the store and the in-memory set. Keys
// this process signs with, now or next, are never deleted.
func (km *keyManager) cleanup(ctx context.Context) error {
	keys, err := km.s.keyStore.ListKeys(ctx)
	if err != nil {
		return fmt.Errorf("auth: listing signing keys: %w", err)
	}
	now := km.s.now()
	keep := map[uuid.UUID]bool{km.current.Load().id: true}
	km.rotMu.Lock()
	if km.next != nil {
		keep[km.next.id] = true
	}
	km.rotMu.Unlock()

	var expired []uuid.UUID
	for _, k := range keys {
		if k != nil && !keep[k.ID] && k.expired(now) {
			expired = append(expired, k.ID)
		}
	}

	km.mu.Lock()
	for id, k := range km.known {
		if !keep[id] && k.expired(now) {
			delete(km.known, id)
		}
	}
	km.mu.Unlock()

	if len(expired) == 0 {
		return nil
	}
	if err := km.s.keyStore.DeleteKeys(ctx, expired); err != nil {
		return fmt.Errorf("auth: deleting expired signing keys: %w", err)
	}
	return nil
}

// firstWait is how long run should wait before its first step. It must be
// computed before run starts, so the schedule does not depend on when the
// goroutine is scheduled.
func (km *keyManager) firstWait() time.Duration {
	return max(km.current.Load().signUntil.Sub(km.s.now()), 0)
}

// run performs rotation work until ctx is cancelled, first after wait and
// then whenever the current key's signing window ends. See step.
func (km *keyManager) run(ctx context.Context, wait time.Duration) {
	if km.s.KeyRotationInterval <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		wait := km.step(ctx)
		if ctx.Err() != nil {
			return
		}
		timer.Reset(wait)
	}
}

// step rotates if the current key's signing window has ended, keeps the next
// key pre-generated, and removes expired keys. It returns how long to wait
// before the next step: until the current window ends, or
// rotationRetryDelay after a failure. If a rotation cannot happen at all, the
// old key keeps signing until signer refuses to use it.
//
// The schedule is derived from the current key rather than kept separately,
// so a rotation already performed by signer is never repeated here.
func (km *keyManager) step(ctx context.Context) time.Duration {
	retry := min(rotationRetryDelay, km.s.KeyRotationInterval)
	if err := km.rotateIfDue(ctx); err != nil {
		if ctx.Err() == nil {
			km.s.logger.ErrorContext(ctx, "auth: rotating signing key", "error", err)
		}
		return retry
	}
	cur := km.current.Load()
	wait := max(cur.signUntil.Sub(km.s.now()), 0)
	if err := km.ensureNext(ctx, cur.signUntil); err != nil {
		if ctx.Err() == nil {
			km.s.logger.ErrorContext(ctx, "auth: pre-generating next signing key", "error", err)
		}
		wait = min(wait, retry)
	}
	if err := km.cleanup(ctx); err != nil && ctx.Err() == nil {
		km.s.logger.WarnContext(ctx, "auth: removing expired signing keys", "error", err)
	}
	return wait
}

// rotateIfDue rotates if the current key's signing window has ended. The
// check is repeated under the lock, so it does nothing if another goroutine
// (such as signer) has already rotated.
func (km *keyManager) rotateIfDue(ctx context.Context) error {
	km.rotMu.Lock()
	defer km.rotMu.Unlock()
	if km.s.now().Before(km.current.Load().signUntil) {
		return nil
	}
	return km.rotateLocked(ctx)
}

// refresh reloads the key set from the store unless another goroutine has
// done so since seen, or a reload was attempted within keyRefreshMinInterval
// (in which case that attempt's error is returned).
func (km *keyManager) refresh(ctx context.Context, seen time.Time) error {
	km.refreshMu.Lock()
	defer km.refreshMu.Unlock()

	now := km.s.now()
	km.mu.RLock()
	fetchedAt, lastAttempt, lastErr := km.fetchedAt, km.lastAttempt, km.lastErr
	km.mu.RUnlock()
	if fetchedAt.After(seen) {
		return nil
	}
	if !lastAttempt.IsZero() && now.Sub(lastAttempt) < keyRefreshMinInterval {
		return lastErr
	}

	keys, err := km.s.keyStore.ListKeys(ctx)
	km.mu.Lock()
	defer km.mu.Unlock()
	km.lastAttempt = now
	if err != nil {
		km.lastErr = fmt.Errorf("auth: listing signing keys: %w", err)
		return km.lastErr
	}
	km.lastErr = nil
	known := make(map[uuid.UUID]*VerificationKey, len(keys))
	for _, k := range keys {
		if k != nil && k.Key() != nil {
			known[k.ID] = k
		}
	}
	km.known = known
	km.fetchedAt = now
	return nil
}

// lookup returns the public key for id. Unknown and expired keys return an
// error wrapping ErrInvalidToken. If the store cannot be reached, a key that
// is already known is still used; otherwise the store error is returned.
func (km *keyManager) lookup(ctx context.Context, id uuid.UUID) (crypto.PublicKey, error) {
	if cur := km.current.Load(); cur.id == id {
		// Honor the stored expiry here too, so this instance agrees with
		// others (and with JWKS) even if rotation has stalled.
		if !cur.expiresAt.IsZero() && km.s.now().After(cur.expiresAt) {
			return nil, fmt.Errorf("%w: signing key %s has expired", ErrInvalidToken, id)
		}
		return cur.private.Public(), nil
	}
	now := km.s.now()

	km.mu.RLock()
	vk, ok := km.known[id]
	fetchedAt := km.fetchedAt
	km.mu.RUnlock()

	stale := fetchedAt.IsZero() || now.Sub(fetchedAt) >= km.s.KeyCacheTTL
	if stale || !ok {
		if err := km.refresh(ctx, fetchedAt); err != nil {
			if !ok {
				return nil, err
			}
			km.s.logger.WarnContext(ctx, "auth: using cached signing key", "error", err)
		} else {
			km.mu.RLock()
			vk, ok = km.known[id]
			km.mu.RUnlock()
		}
	}
	if !ok {
		return nil, fmt.Errorf("%w: unknown signing key %s", ErrInvalidToken, id)
	}
	if vk.expired(now) {
		return nil, fmt.Errorf("%w: signing key %s has expired", ErrInvalidToken, id)
	}
	return vk.Key(), nil
}
