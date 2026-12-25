package passkeysqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/tpyle/auth/passkey"
	"github.com/tpyle/auth/v2"
)

// selectUser is completed with a condition. scanUser reads its rows.
const selectUser = `SELECT subject, handle, name, display_name FROM auth_passkey_users WHERE `

// LookupUser implements [passkey.UserStore].
func (s *Store) LookupUser(ctx context.Context, subject string) (passkey.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, selectUser+`subject = ?`, subject))
}

// LookupUserByHandle implements [passkey.UserStore].
func (s *Store) LookupUserByHandle(ctx context.Context, handle []byte) (passkey.User, error) {
	return scanUser(s.db.QueryRowContext(ctx, selectUser+`handle = ?`, handle))
}

func scanUser(row *sql.Row) (passkey.User, error) {
	var u passkey.User
	err := row.Scan(&u.Subject, &u.Handle, &u.Name, &u.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return passkey.User{}, fmt.Errorf("%w: no passkey user matches", auth.ErrUserNotFound)
	}
	if err != nil {
		return passkey.User{}, err
	}
	return u, nil
}

// EnsureUser returns the WebAuthn identity of subject, creating it with a
// new handle from passkey.NewUserHandle if it does not exist yet. name is
// what authenticators show when the user picks a passkey (empty means
// subject), and displayName a friendlier version of it (empty means name).
//
// An existing user is returned unchanged, so it is safe to call before every
// registration. Concurrent calls for the same subject all return the same
// handle.
func (s *Store) EnsureUser(ctx context.Context, subject, name, displayName string) (passkey.User, error) {
	if subject == "" {
		return passkey.User{}, errors.New("passkeysqlite: subject must not be empty")
	}
	if name == "" {
		name = subject
	}
	var u passkey.User
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO auth_passkey_users (subject, handle, name, display_name, created_at)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (subject) DO NOTHING`,
			subject, passkey.NewUserHandle(), name, displayName, s.now().UnixMicro())
		if err != nil {
			return err
		}
		u, err = scanUser(tx.QueryRowContext(ctx, selectUser+`subject = ?`, subject))
		return err
	})
	if err != nil {
		return passkey.User{}, err
	}
	return u, nil
}

// DeleteUser deletes subject's WebAuthn identity and every credential
// registered to it. Call it when deleting the account. Deleting an unknown
// subject is not an error. A registration that finishes concurrently either
// has its credential deleted too or fails with [auth.ErrUserNotFound].
func (s *Store) DeleteUser(ctx context.Context, subject string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_passkey_users WHERE subject = ?`, subject); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM auth_passkey_credentials WHERE subject = ?`, subject)
		return err
	})
}
