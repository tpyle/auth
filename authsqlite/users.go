package authsqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/tpyle/auth/v2"
)

// ErrUserExists is returned, wrapped, by [Store.CreateUser] when the
// username is taken.
var ErrUserExists = errors.New("authsqlite: user already exists")

// LookupPasswordHash implements [auth.UserStore]. Usernames are
// case-sensitive.
func (s *Store) LookupPasswordHash(ctx context.Context, username string) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx,
		`SELECT password_hash FROM auth_users WHERE username = ?`, username).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: %q", auth.ErrUserNotFound, username)
	}
	return hash, err
}

// UpdatePasswordHash implements [auth.PasswordHashUpdater]. It is a
// compare-and-swap: the hash is replaced only if it is still oldHash.
func (s *Store) UpdatePasswordHash(ctx context.Context, username, oldHash, newHash string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE auth_users SET password_hash = ? WHERE username = ? AND password_hash = ?`,
		newHash, username, oldHash)
	return err
}

// CreateUser creates a user with the given password hash. It returns an
// error wrapping [ErrUserExists] if the username is taken, so it is safe to
// call from a sign-up handler: of two concurrent sign-ups for one username,
// exactly one succeeds. encodedHash should come from auth.HashPassword or
// Authorizer.HashPassword.
func (s *Store) CreateUser(ctx context.Context, username, encodedHash string) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_users (username, password_hash) VALUES (?, ?) ON CONFLICT (username) DO NOTHING`,
		username, encodedHash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return fmt.Errorf("%w: %q", ErrUserExists, username)
	}
	return err
}

// SetPasswordHash creates the user if it does not exist, or replaces its
// hash if it does. To register new users without replacing existing ones,
// use [Store.CreateUser]. encodedHash should come from auth.HashPassword or
// Authorizer.HashPassword.
func (s *Store) SetPasswordHash(ctx context.Context, username, encodedHash string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_users (username, password_hash) VALUES (?, ?)
		ON CONFLICT (username) DO UPDATE SET password_hash = excluded.password_hash`,
		username, encodedHash)
	return err
}
