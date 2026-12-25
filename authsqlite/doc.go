// Package authsqlite stores the state of a [github.com/tpyle/auth/v2]
// Authorizer in SQLite, using only database/sql.
//
// A single [Store] implements every store interface the auth package uses:
// [auth.UserStore], [auth.PasswordHashUpdater], [auth.KeyStore],
// [auth.RefreshTokenStore] and [auth.RefreshTokenPurger]. Create one with
// [New], create its tables with [Store.Migrate], and pass it to [auth.New]
// with [Store.Options]:
//
//	store := authsqlite.New(db)
//	if err := store.Migrate(ctx); err != nil {
//		return err
//	}
//	a, err := auth.New(ctx, store.Options()...)
//
// # Drivers
//
// The package imports no driver, so choose one yourself. It is tested with
// modernc.org/sqlite (pure Go) and github.com/mattn/go-sqlite3 (cgo). Any
// other driver works if it accepts "?" placeholders and is built on SQLite
// 3.37 or later.
//
// Set a busy timeout, so that concurrent writers wait for each other instead
// of failing with "database is locked", and preferably WAL mode, so that
// readers do not wait for writers:
//
//	sql.Open("sqlite", "file:auth.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)") // modernc.org/sqlite
//	sql.Open("sqlite3", "file:auth.db?_busy_timeout=5000&_journal_mode=WAL")                // mattn/go-sqlite3
//
// Each connection to ":memory:" opens a separate, empty database, so call
// db.SetMaxOpenConns(1) when using one.
//
// # Tables
//
// The tables are auth_users, auth_signing_keys, auth_refresh_families,
// auth_refresh_tokens and auth_schema, which records the schema version.
// Times are integers: microseconds since the Unix epoch. To read one in SQL,
// use datetime(expires_at / 1000000, 'unixepoch').
//
// If your application has its own user table, implement [auth.UserStore] on
// it and pass it after the store's options, which overrides the store:
//
//	auth.New(ctx, append(store.Options(), auth.WithUserStore(myUsers))...)
//
// Refresh tokens are not linked to auth_users, so deleting a user does not
// end their sessions. Call Authorizer.RevokeAllSessions after deleting one.
//
// # Concurrency
//
// Some refresh-token operations must be atomic with respect to each other
// (see [auth.RefreshTokenStore]). SQLite allows one writer at a time, and
// every transaction here starts with a write, so it holds the write lock
// before it reads anything. That works with any transaction mode the driver
// uses, including the default, deferred.
//
// # Maintenance
//
// Every Authorizer that uses the store deletes expired refresh tokens and
// sessions in the background, every auth.Config.RefreshPurgeInterval
// (default one hour), and expired signing keys. No scheduled job is needed.
package authsqlite
