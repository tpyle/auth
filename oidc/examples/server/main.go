// Command server is a small web app with login through an OpenID Connect
// provider, automatic sign-up, and linking and unlinking of identities.
//
//	cd oidc && go run ./examples/server
//
// Then open http://localhost:8080. By default it uses a built-in fake
// provider that logs everyone in as the same user. To use a real one,
// register http://localhost:8080/auth/callback as a redirect URL with it and
// set OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET.
package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"html/template"
	"log"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/tpyle/auth/oidc"
	"github.com/tpyle/auth/oidc/internal/fakeidp"
	"github.com/tpyle/auth/v2"
)

const (
	providerName  = "example"
	sessionCookie = "session"
)

func main() {
	a, err := auth.New(context.Background(), auth.WithAuthCookie(sessionCookie))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = a.Close() }()

	const origin = "http://localhost:8080"
	provider := oidc.Provider{
		Name:         providerName,
		Issuer:       os.Getenv("OIDC_ISSUER"),
		ClientID:     os.Getenv("OIDC_CLIENT_ID"),
		ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
	}
	var idp http.Handler
	if provider.Issuer == "" {
		provider, idp = fakeProvider(origin)
		slog.Warn("OIDC_ISSUER is not set; using a fake provider")
	}
	provider.RedirectURL = origin + "/auth/callback"

	client, err := newClient(a, provider)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              "localhost:8080",
		Handler:           newHandler(a, client, idp),
		ReadHeaderTimeout: 5 * time.Second,
	}
	slog.Info("open " + origin)
	log.Fatal(srv.ListenAndServe())
}

// fakeProvider returns a provider served by this process under /idp.
func fakeProvider(origin string) (oidc.Provider, http.Handler) {
	idp := fakeidp.New(origin+"/idp", "example", "example-secret", map[string]any{
		"sub": "1234", "name": "Alice Example", "email": "alice@example.com", "email_verified": true,
	})
	return oidc.Provider{Name: providerName, Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret}, idp
}

func newClient(issuer oidc.TokenIssuer, provider oidc.Provider) (*oidc.Client, error) {
	return oidc.New(
		oidc.WithProvider(provider),
		oidc.WithIdentityStore(oidc.NewMemoryIdentityStore()),
		oidc.WithTokenIssuer(issuer),
		// A real application would insert a row into its user table here, and
		// refuse people who may not sign up.
		oidc.WithUserProvisioner(func(_ context.Context, u oidc.ExternalUser) (string, error) {
			return "user-" + rand.Text()[:8], nil
		}),
	)
}

var page = template.Must(template.New("").Parse(`<!doctype html>
<title>OIDC example</title>
{{if .Subject}}
<p>Signed in as <b>{{.Subject}}</b></p>
<ul>{{range .Identities}}
<li>{{.Email}} at {{.Issuer}}
<form method="post" action="/auth/unlink">
<input type="hidden" name="issuer" value="{{.Issuer}}"><input type="hidden" name="id" value="{{.ExternalID}}">
<button>Unlink</button></form></li>{{end}}
</ul>
<form method="post" action="/auth/link"><button>Link an account</button></form>
<form method="post" action="/logout"><button>Sign out</button></form>
{{else}}
<form method="post" action="/auth/login"><button>Sign in</button></form>
{{end}}`))

func newHandler(a *auth.Authorizer, client *oidc.Client, idp http.Handler) http.Handler {
	mux := http.NewServeMux()
	if idp != nil {
		mux.Handle("/idp/", idp)
	}
	mux.Handle("GET /{$}", a.AuthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data struct {
			Subject    string
			Identities []oidc.Identity
		}
		if subject, ok := auth.SubjectFromContext(r.Context()); ok {
			ids, err := client.ListIdentities(r.Context(), subject)
			if err != nil {
				fail(w, r, err)
				return
			}
			data.Subject, data.Identities = subject, ids
		}
		if err := page.Execute(w, data); err != nil {
			slog.ErrorContext(r.Context(), "rendering page", "error", err)
		}
	})))

	mux.HandleFunc("POST /auth/login", func(w http.ResponseWriter, r *http.Request) {
		redirect, err := client.BeginLogin(r.Context(), providerName)
		if err != nil {
			fail(w, r, err)
			return
		}
		client.SendRedirect(w, redirect)
	})
	mux.Handle("POST /auth/link", a.RequireAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject, _ := auth.SubjectFromContext(r.Context())
		redirect, err := client.BeginLink(r.Context(), providerName, subject)
		if err != nil {
			fail(w, r, err)
			return
		}
		client.SendRedirect(w, redirect)
	})))
	// One callback serves both.
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		res, err := client.Finish(r.Context(), client.CallbackFromRequest(w, r))
		if err != nil {
			fail(w, r, err)
			return
		}
		if res.Action == oidc.ActionLogin {
			setSession(w, res.Tokens.AccessToken, res.Tokens.AccessTokenExpiresAt)
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.Handle("POST /auth/unlink", a.RequireAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A real application would first check that the user has another way
		// to sign in.
		subject, _ := auth.SubjectFromContext(r.Context())
		if err := client.Unlink(r.Context(), subject, r.PostFormValue("issuer"), r.PostFormValue("id")); err != nil {
			fail(w, r, err)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})))
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		setSession(w, "", time.Unix(1, 0))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	// The session is a cookie, so refuse cross-site POSTs.
	return http.NewCrossOriginProtection().Handler(mux)
}

func setSession(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", Expires: expires,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: false, // this example runs on http://localhost; use true in production
	})
}

// fail maps err to a status and message without leaking details.
func fail(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := http.StatusInternalServerError, ""
	switch {
	case errors.Is(err, oidc.ErrInvalidLogin):
		status, msg = http.StatusBadRequest, "This login has expired. Please try again."
	case errors.Is(err, oidc.ErrLoginDeclined):
		status, msg = http.StatusForbidden, "The login was cancelled."
	case errors.Is(err, auth.ErrInvalidCredentials), errors.Is(err, oidc.ErrNotLinked):
		status, msg = http.StatusUnauthorized, "You could not be signed in."
	case errors.Is(err, oidc.ErrIdentityExists):
		status, msg = http.StatusConflict, "That account is already linked to another user."
	case errors.Is(err, oidc.ErrIdentityNotFound):
		status = http.StatusNotFound
	case errors.Is(err, oidc.ErrProviderUnavailable):
		status, msg = http.StatusBadGateway, "The login provider is unavailable. Please try again later."
		slog.WarnContext(r.Context(), "provider unavailable", "error", err)
	default:
		slog.ErrorContext(r.Context(), "request failed", "error", err)
	}
	http.Error(w, cmp.Or(msg, http.StatusText(status)), status)
}
