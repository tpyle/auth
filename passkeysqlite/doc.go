// Package passkeysqlite stores the state of a
// [github.com/tpyle/auth/passkey] service in SQLite, using only database/sql.
//
// A single [Store] implements the three passkey store interfaces:
// [passkey.UserStore], [passkey.CredentialStore] and
// [passkey.CeremonyStore]. Create one with [New], create its tables with
// [Store.Migrate], and pass it to [passkey.New] with [Store.Options]:
//
//	store := passkeysqlite.New(db)
//	if err := store.Migrate(ctx); err != nil {
//		return err
//	}
//	pk, err := passkey.New(append(store.Options(),
//		passkey.WithRelyingParty("example.com", "Example", "https://example.com"),
//		passkey.WithTokenIssuer(authorizer),
//	)...)
//
// It is a separate module from [github.com/tpyle/auth/authsqlite], because
// the passkey module requires a WebAuthn library. The two can share one
// database, and have the same requirements for it: any driver built on SQLite
// 3.37 or later that accepts "?" placeholders, opened with a busy timeout.
// See the authsqlite documentation for data source names.
//
// # Users
//
// WebAuthn identifies each user by a random, permanent "user handle". The
// store keeps handles in their own table, keyed by subject (the username used
// by the auth package), so users do not need a password to have passkeys.
// Call [Store.EnsureUser] before a user's first passkey registration, for
// example at sign-up or just before [passkey.Passkeys.BeginRegistration].
// Call [Store.DeleteUser] when deleting an account.
//
// # Tables
//
// The tables are auth_passkey_users, auth_passkey_credentials,
// auth_passkey_ceremonies and auth_passkey_schema, which records the schema
// version. Times are integers: microseconds since the Unix epoch.
//
// # Maintenance
//
// Expired ceremonies are deleted by [Store.SaveCeremony], one batch at a
// time and at most once a minute per Store unless a backlog remains (see
// [WithCeremonyPurgeInterval]), so abandoned ceremonies do not accumulate.
// [Store.PurgeExpiredCeremonies] purges everything on demand.
package passkeysqlite
