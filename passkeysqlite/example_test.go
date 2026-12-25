package passkeysqlite_test

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"github.com/tpyle/auth/authsqlite"
	"github.com/tpyle/auth/passkey"
	"github.com/tpyle/auth/passkeysqlite"
	"github.com/tpyle/auth/v2"
	_ "modernc.org/sqlite"
)

// Example wires authsqlite and passkeysqlite to one database, so passwords,
// sessions and passkeys share it.
func Example() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1) // each connection to ":memory:" is a separate database

	core := authsqlite.New(db)
	if err := core.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	passkeys := passkeysqlite.New(db)
	if err := passkeys.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	a, err := auth.New(ctx, core.Options()...)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = a.Close() }()

	pk, err := passkey.New(append(passkeys.Options(),
		passkey.WithRelyingParty("example.com", "Example", "https://example.com"),
		passkey.WithTokenIssuer(a),
	)...)
	if err != nil {
		log.Fatal(err)
	}

	// Give alice a WebAuthn identity, then start adding a passkey. The
	// options go to navigator.credentials.create in the browser.
	if _, err := passkeys.EnsureUser(ctx, "alice", "alice@example.com", "Alice"); err != nil {
		log.Fatal(err)
	}
	ch, err := pk.BeginRegistration(ctx, "alice")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("registration options ready:", len(ch.Options) > 0)
	// Output:
	// registration options ready: true
}
