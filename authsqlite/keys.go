package authsqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/tpyle/auth/v2"
)

// StoreKey implements [auth.KeyStore].
func (s *Store) StoreKey(ctx context.Context, key *auth.VerificationKey) error {
	der, err := key.MarshalPublicKey()
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO auth_signing_keys (id, public_key, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		key.ID.String(), der, key.CreatedAt.UnixMicro(), nullMicros(key.ExpiresAt))
	return err
}

// ListKeys implements [auth.KeyStore]. Keys of algorithms the auth package
// does not support are left out, because an instance running a newer version
// may have stored them.
func (s *Store) ListKeys(ctx context.Context) ([]*auth.VerificationKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, public_key, created_at, expires_at FROM auth_signing_keys`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // iteration errors are reported by rows.Err
	var keys []*auth.VerificationKey
	for rows.Next() {
		var (
			id        string
			der       []byte
			createdAt int64
			expiresAt sql.NullInt64
		)
		if err := rows.Scan(&id, &der, &createdAt, &expiresAt); err != nil {
			return nil, err
		}
		k := &auth.VerificationKey{CreatedAt: fromMicros(createdAt), ExpiresAt: fromNullMicros(expiresAt)}
		if k.ID, err = uuid.Parse(id); err != nil {
			return nil, fmt.Errorf("authsqlite: signing key %q: %w", id, err)
		}
		if err := k.UnmarshalPublicKey(der); errors.Is(err, auth.ErrUnsupportedKey) {
			continue
		} else if err != nil {
			return nil, fmt.Errorf("authsqlite: signing key %s: %w", id, err)
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// DeleteKeys implements [auth.KeyStore]. IDs that do not exist are ignored.
func (s *Store) DeleteKeys(ctx context.Context, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `DELETE FROM auth_signing_keys WHERE id = ?`, id.String()); err != nil {
				return err
			}
		}
		return nil
	})
}
