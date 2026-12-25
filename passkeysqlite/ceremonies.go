package passkeysqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"uuid"

	"github.com/tpyle/auth/passkey"
)

// SaveCeremony implements [passkey.CeremonyStore]. At most once per
// [WithCeremonyPurgeInterval] it first deletes one batch of expired
// ceremonies, so a large backlog never delays a single request by much; if
// the batch was full, the next call deletes another one. The purge is not
// stopped by ctx being cancelled, but gives up after 5 seconds. A failed
// purge does not fail the call; it is retried after the interval.
func (s *Store) SaveCeremony(ctx context.Context, id uuid.UUID, data []byte, expiresAt time.Time) error {
	if now, ok := s.purgeDue(); ok {
		purgeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ceremonyPurgeTimeout)
		_, more, err := s.purgeBatch(purgeCtx, now)
		cancel()
		if more && err == nil {
			s.purgeAgainNow()
		}
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_passkey_ceremonies (id, data, expires_at) VALUES (?, ?, ?)`,
		id.String(), data, expiresAt.UnixMicro())
	return err
}

// ConsumeCeremony implements [passkey.CeremonyStore]. One statement deletes
// the ceremony and returns its data, so it is finished at most once even when
// two requests race. An expired ceremony is deleted too, but reported as not
// found.
func (s *Store) ConsumeCeremony(ctx context.Context, id uuid.UUID, now time.Time) ([]byte, error) {
	var (
		data      []byte
		expiresAt int64
	)
	// The transaction makes the commit explicit. Without it, a failure to
	// commit would surface only when the driver resets the statement.
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			`DELETE FROM auth_passkey_ceremonies WHERE id = ? RETURNING data, expires_at`, id.String(),
		).Scan(&data, &expiresAt)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, passkey.ErrCeremonyNotFound
	}
	if err != nil {
		return nil, err
	}
	if !now.Before(fromMicros(expiresAt)) {
		return nil, passkey.ErrCeremonyNotFound
	}
	return data, nil
}

// PurgeExpiredCeremonies deletes ceremonies that expired before now, in
// batches of 1000, and returns how many it deleted. [Store.SaveCeremony]
// purges periodically; call this to purge on your own schedule instead.
func (s *Store) PurgeExpiredCeremonies(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	for {
		n, more, err := s.purgeBatch(ctx, now)
		total += n
		if err != nil || !more {
			return total, err
		}
	}
}

// purgeBatch deletes up to one batch of ceremonies that expired before now.
// It reports how many it deleted and whether more may remain.
func (s *Store) purgeBatch(ctx context.Context, now time.Time) (int64, bool, error) {
	// The ORDER BY makes the choice of rows deterministic, which databases
	// that replicate statements, such as github.com/tpyle/msql, rely on.
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM auth_passkey_ceremonies WHERE id IN (
			SELECT id FROM auth_passkey_ceremonies WHERE expires_at < ? ORDER BY expires_at, id LIMIT ?)`,
		now.UnixMicro(), s.purgeBatchSize)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	return n, n == int64(s.purgeBatchSize), err
}

// purgeDue reports whether SaveCeremony should purge now, and if so records
// that it did. A clock that moved backwards also purges.
func (s *Store) purgeDue() (time.Time, bool) {
	if s.purgeInterval <= 0 {
		return time.Time{}, false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastPurge.IsZero() && !now.Before(s.lastPurge) && now.Before(s.lastPurge.Add(s.purgeInterval)) {
		return time.Time{}, false
	}
	s.lastPurge = now
	return now, true
}

// purgeAgainNow makes the next SaveCeremony purge without waiting for the
// interval, because the last purge left a backlog.
func (s *Store) purgeAgainNow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastPurge = time.Time{}
}
