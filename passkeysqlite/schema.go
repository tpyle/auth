package passkeysqlite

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
// same name but another origin exists. passkeygorm, for example, uses the same
// names with different column types.
var migrations = [][]string{
	{
		`CREATE TABLE auth_passkey_users (
			subject      TEXT NOT NULL PRIMARY KEY, -- the username
			handle       BLOB NOT NULL UNIQUE,      -- WebAuthn user handle
			name         TEXT NOT NULL,
			display_name TEXT NOT NULL,             -- empty = same as name
			created_at   INTEGER NOT NULL
		) STRICT`,

		// The columns mirror passkey.Credential.
		`CREATE TABLE auth_passkey_credentials (
			id                 BLOB NOT NULL PRIMARY KEY,
			subject            TEXT NOT NULL,
			public_key         BLOB NOT NULL,    -- COSE_Key
			sign_count         INTEGER NOT NULL, -- only ever raised
			aaguid             BLOB,
			transports         TEXT NOT NULL,    -- JSON array of strings
			attestation_type   TEXT NOT NULL,
			attestation_format TEXT NOT NULL,
			user_verified      INTEGER NOT NULL, -- never cleared
			backup_eligible    INTEGER NOT NULL,
			backup_state       INTEGER NOT NULL,
			clone_warning      INTEGER NOT NULL, -- never cleared
			label              TEXT NOT NULL,
			created_at         INTEGER NOT NULL,
			last_used_at       INTEGER           -- NULL = never
		) STRICT`,
		`CREATE INDEX auth_passkey_credentials_subject ON auth_passkey_credentials (subject)`,

		// The state of a registration or login between its two steps.
		`CREATE TABLE auth_passkey_ceremonies (
			id         TEXT NOT NULL PRIMARY KEY, -- UUID
			data       BLOB NOT NULL,             -- opaque to the store
			expires_at INTEGER NOT NULL
		) STRICT`,
		`CREATE INDEX auth_passkey_ceremonies_expires_at ON auth_passkey_ceremonies (expires_at)`,
	},
}

// Migrate creates the tables the store uses, or updates them to the version
// this package needs. Call it on every start, before passkey.New. Concurrent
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
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS auth_passkey_schema (
		id      INTEGER PRIMARY KEY CHECK (id = 1), -- at most one row
		version INTEGER NOT NULL
	) STRICT`); err != nil {
		return fmt.Errorf("passkeysqlite: creating auth_passkey_schema: %w", err)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO auth_passkey_schema (id, version) VALUES (1, 0) ON CONFLICT (id) DO NOTHING`); err != nil {
			return fmt.Errorf("passkeysqlite: locking the schema version: %w", err)
		}
		var version int
		if err := tx.QueryRowContext(ctx, `SELECT version FROM auth_passkey_schema WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("passkeysqlite: reading the schema version: %w", err)
		}
		if version < 0 || version > len(migrations) {
			return fmt.Errorf("passkeysqlite: the database has schema version %d, but this version of the package supports only up to %d",
				version, len(migrations))
		}
		for ; version < len(migrations); version++ {
			for _, stmt := range migrations[version] {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("passkeysqlite: migrating to schema version %d: %w", version+1, err)
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE auth_passkey_schema SET version = ? WHERE id = 1`, version+1); err != nil {
				return fmt.Errorf("passkeysqlite: recording schema version %d: %w", version+1, err)
			}
		}
		return nil
	})
}
