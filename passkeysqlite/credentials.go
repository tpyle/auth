package passkeysqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tpyle/auth/passkey"
	"github.com/tpyle/auth/v2"
)

// ListCredentials implements [passkey.CredentialStore]. Credentials are
// ordered by registration time.
func (s *Store) ListCredentials(ctx context.Context, subject string) ([]passkey.Credential, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, subject, public_key, sign_count, aaguid, transports, attestation_type, attestation_format,
			user_verified, backup_eligible, backup_state, clone_warning, label, created_at, last_used_at
		FROM auth_passkey_credentials WHERE subject = ? ORDER BY created_at, id`, subject)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // iteration errors are reported by rows.Err
	var out []passkey.Credential
	for rows.Next() {
		var (
			c          passkey.Credential
			transports string
			createdAt  int64
			lastUsedAt sql.NullInt64
		)
		if err := rows.Scan(&c.ID, &c.Subject, &c.PublicKey, &c.SignCount, &c.AAGUID, &transports,
			&c.AttestationType, &c.AttestationFormat, &c.UserVerified, &c.BackupEligible, &c.BackupState,
			&c.CloneWarning, &c.Label, &createdAt, &lastUsedAt); err != nil {
			return nil, fmt.Errorf("passkeysqlite: reading a credential of %q: %w", subject, err)
		}
		if err := json.Unmarshal([]byte(transports), &c.Transports); err != nil {
			return nil, fmt.Errorf("passkeysqlite: transports of credential %x: %w", c.ID, err)
		}
		c.CreatedAt = fromMicros(createdAt)
		if lastUsedAt.Valid {
			c.LastUsedAt = fromMicros(lastUsedAt.Int64)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreateCredential implements [passkey.CredentialStore]. It fails with an
// error wrapping [passkey.ErrCredentialExists] if any user already has a
// credential with the same ID, and with one wrapping [auth.ErrUserNotFound]
// if c.Subject has no passkey user, for example because [Store.DeleteUser]
// ran while the registration was in progress.
func (s *Store) CreateCredential(ctx context.Context, c passkey.Credential) error {
	if len(c.ID) == 0 {
		return errors.New("passkeysqlite: credential has no ID")
	}
	transports, err := json.Marshal(c.Transports)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		// The insert comes first to take the write lock; it is rolled back if
		// the user does not exist.
		res, err := tx.ExecContext(ctx,
			`INSERT INTO auth_passkey_credentials (id, subject, public_key, sign_count, aaguid, transports,
				attestation_type, attestation_format, user_verified, backup_eligible, backup_state,
				clone_warning, label, created_at, last_used_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
			c.ID, c.Subject, c.PublicKey, int64(c.SignCount), c.AAGUID, string(transports),
			c.AttestationType, c.AttestationFormat, c.UserVerified, c.BackupEligible, c.BackupState,
			c.CloneWarning, c.Label, c.CreatedAt.UnixMicro(), nullMicros(c.LastUsedAt))
		if err != nil {
			return err
		}
		inserted, err := res.RowsAffected()
		if err != nil {
			return err
		}
		// A credential must not be left behind under a deleted subject, where
		// a later user with the same subject would inherit it.
		var hasUser bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM auth_passkey_users WHERE subject = ?)`, c.Subject).Scan(&hasUser); err != nil {
			return err
		}
		if !hasUser {
			return fmt.Errorf("%w: %q has no passkey user", auth.ErrUserNotFound, c.Subject)
		}
		if inserted == 0 {
			return passkey.ErrCredentialExists
		}
		return nil
	})
}

// RecordCredentialUse implements [passkey.CredentialStore]. A single UPDATE
// keeps the larger signature counter and never clears UserVerified or
// CloneWarning, so racing logins cannot undo each other.
func (s *Store) RecordCredentialUse(ctx context.Context, u passkey.CredentialUse) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE auth_passkey_credentials SET
			sign_count    = max(sign_count, ?),
			backup_state  = ?,
			user_verified = user_verified OR ?,
			clone_warning = clone_warning OR ?,
			last_used_at  = coalesce(?, last_used_at)
		WHERE id = ?`,
		int64(u.SignCount), u.BackupState, u.UserVerified, u.CloneWarning, nullMicros(u.UsedAt), u.ID)
	return err
}

// DeleteCredential implements [passkey.CredentialStore]. It returns an error
// wrapping [passkey.ErrCredentialNotFound] unless subject has a credential
// with the given ID.
func (s *Store) DeleteCredential(ctx context.Context, subject string, id []byte) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM auth_passkey_credentials WHERE id = ? AND subject = ?`, id, subject)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return passkey.ErrCredentialNotFound
	}
	return err
}
