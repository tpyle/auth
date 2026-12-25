package authsqlite_test

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"github.com/tpyle/auth/authsqlite"
	"github.com/tpyle/auth/v2"
	_ "modernc.org/sqlite"
)

func Example() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1) // each connection to ":memory:" is a separate database

	store := authsqlite.New(db)
	if err := store.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	a, err := auth.New(ctx, store.Options()...)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = a.Close() }()

	// Registration.
	hash, err := a.HashPassword(ctx, []byte("correct horse battery staple"))
	if err != nil {
		log.Fatal(err)
	}
	if err := store.CreateUser(ctx, "alice", hash); err != nil {
		log.Fatal(err)
	}

	// Login, verification and refresh.
	pair, err := a.Login(ctx, "alice", []byte("correct horse battery staple"))
	if err != nil {
		log.Fatal(err)
	}
	claims, err := a.VerifyAccessToken(ctx, pair.AccessToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("logged in as", claims.Subject)

	pair, err = a.Refresh(ctx, pair.RefreshToken)
	if err != nil {
		log.Fatal(err)
	}
	if err := a.Logout(ctx, pair.RefreshToken); err != nil {
		log.Fatal(err)
	}
	fmt.Println("logged out")
	// Output:
	// logged in as alice
	// logged out
}
