package authsqlite

import (
	"context"
	"database/sql"
	"fmt"
)

// migrations holds the statements that bring the schema from each version to
// the next. The schema version is the number of entries applied, so entries
// that have been released must not be changed, only added to.
//
// CREATE TABLE has no IF NOT EXISTS, so that Migrate fails if a table of the
// same name but another origin exists. authgorm, for example, uses some of
// the same names with different column types.
var migrations = [][]string{
	{
		`CREATE TABLE auth_users (
			username      TEXT NOT NULL PRIMARY KEY,
			password_hash TEXT NOT NULL -- PHC-encoded Argon2id
		) STRICT`,

		`CREATE TABLE auth_signing_keys (
			id         TEXT NOT NULL PRIMARY KEY, -- UUID, the "kid" header
			public_key BLOB NOT NULL,             -- PKIX DER
			created_at INTEGER NOT NULL,
			expires_at INTEGER                    -- NULL = never
		) STRICT`,

		// One row per login session. Revoked rows are kept until expires_at
		// so that a refresh in flight cannot add a token to them.
		`CREATE TABLE auth_refresh_families (
			id         TEXT NOT NULL PRIMARY KEY, -- UUID
			subject    TEXT NOT NULL,
			revoked    INTEGER NOT NULL DEFAULT 0,
			expires_at INTEGER NOT NULL           -- latest expiry of any token in it
		) STRICT`,
		`CREATE INDEX auth_refresh_families_subject ON auth_refresh_families (subject)`,
		`CREATE INDEX auth_refresh_families_expires_at ON auth_refresh_families (expires_at)`,

		`CREATE TABLE auth_refresh_tokens (
			id         TEXT NOT NULL PRIMARY KEY, -- UUID, the "jti" claim
			parent_id  TEXT NOT NULL,             -- token it replaced, or the nil UUID
			family_id  TEXT NOT NULL,             -- auth_refresh_families.id
			subject    TEXT NOT NULL,
			issued_at  INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at    INTEGER                    -- NULL = unused
		) STRICT`,
		`CREATE INDEX auth_refresh_tokens_family_id ON auth_refresh_tokens (family_id)`,
		`CREATE INDEX auth_refresh_tokens_subject ON auth_refresh_tokens (subject)`,
		`CREATE INDEX auth_refresh_tokens_expires_at ON auth_refresh_tokens (expires_at)`,
	},
}

// Migrate creates the tables the store uses, or updates them to the version
// this package needs. Call it on every start, before auth.New. Concurrent
// calls, also from other processes, are safe. The exception is SQLite's own:
// connections that switch a new database file to WAL mode at the same moment
// can fail with "database is locked" whatever the busy timeout. If several
// processes may create the file together, retry.
//
// It returns an error, leaving existing tables unchanged, if the database
// already has a table with one of the names it creates, or was migrated by a
// newer version of this package.
func (s *Store) Migrate(ctx context.Context) error {
	// This runs outside the transaction because it takes no write lock if the
	// table exists; see inTx.
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS auth_schema (
		id      INTEGER PRIMARY KEY CHECK (id = 1), -- at most one row
		version INTEGER NOT NULL
	) STRICT`); err != nil {
		return fmt.Errorf("authsqlite: creating auth_schema: %w", err)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO auth_schema (id, version) VALUES (1, 0) ON CONFLICT (id) DO NOTHING`); err != nil {
			return fmt.Errorf("authsqlite: locking the schema version: %w", err)
		}
		var version int
		if err := tx.QueryRowContext(ctx, `SELECT version FROM auth_schema WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("authsqlite: reading the schema version: %w", err)
		}
		if version < 0 || version > len(migrations) {
			return fmt.Errorf("authsqlite: the database has schema version %d, but this version of the package supports only up to %d",
				version, len(migrations))
		}
		for ; version < len(migrations); version++ {
			for _, stmt := range migrations[version] {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("authsqlite: migrating to schema version %d: %w", version+1, err)
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE auth_schema SET version = ? WHERE id = 1`, version+1); err != nil {
				return fmt.Errorf("authsqlite: recording schema version %d: %w", version+1, err)
			}
		}
		return nil
	})
}
