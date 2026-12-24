package oidc_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/tpyle/auth/oidc"
	"github.com/tpyle/auth/v2"
)

// The client is created next to the Authorizer, sharing its claims provider.
// One callback handles logins and links.
func Example() {
	a, err := auth.New(context.Background(), auth.WithRefreshTokenStore(auth.NewMemoryRefreshTokenStore()))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = a.Close() }()

	client, err := oidc.New(
		oidc.WithProvider(oidc.Provider{
			Name:         "google",
			Issuer:       "https://accounts.google.com",
			ClientID:     "client-id",
			ClientSecret: "client-secret",
			RedirectURL:  "https://example.com/auth/callback",
		}),
		oidc.WithIdentityStore(oidc.NewMemoryIdentityStore()), // use your database
		oidc.WithTokenIssuer(a),
	)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/{provider}/login", func(w http.ResponseWriter, r *http.Request) {
		redirect, err := client.BeginLogin(r.Context(), r.PathValue("provider"))
		if err != nil {
			http.Error(w, "login unavailable", http.StatusBadGateway)
			return
		}
		client.SendRedirect(w, redirect)
	})
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		res, err := client.Finish(r.Context(), client.CallbackFromRequest(w, r))
		if err != nil {
			http.Error(w, "login failed", http.StatusUnauthorized)
			return
		}
		if res.Action == oidc.ActionLogin {
			// Store res.Tokens in the browser, as after a password login.
			_ = res.Tokens
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}

// A provisioner decides who may sign up. The email domain only means
// something if the provider vouches for the address.
func ExampleUserProvisioner() {
	var provision oidc.UserProvisioner = func(_ context.Context, u oidc.ExternalUser) (string, error) {
		if !u.EmailVerified || !strings.HasSuffix(u.Email, "@example.com") {
			return "", fmt.Errorf("sign-up refused: %w", auth.ErrInvalidCredentials)
		}
		return "new-user-id", nil // insert a row into the user table
	}
	_, err := provision(context.Background(), oidc.ExternalUser{Email: "mallory@evil.example", EmailVerified: true})
	fmt.Println(errors.Is(err, auth.ErrInvalidCredentials))
	// Output: true
}
