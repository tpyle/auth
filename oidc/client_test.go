package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tpyle/auth/oidc/internal/fakeidp"
	"github.com/tpyle/auth/v2"
)

func TestLogin(t *testing.T) {
	e := newEnv(t, WithClaimsProvider(func(_ context.Context, subject string) (map[string]any, error) {
		return map[string]any{"role": "admin-" + subject}, nil
	}))
	e.linkIdentity("alice")
	res, err := e.finish(e.visit(e.beginLogin()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != ActionLogin || res.Subject != "alice" || res.Created || res.Identity.ExternalID != testUserID {
		t.Errorf("result = %+v", res)
	}
	if res.Tokens == nil || res.Tokens.AccessToken != "access-alice" {
		t.Errorf("tokens = %+v", res.Tokens)
	}
	if u := res.User; u.Provider != "idp" || u.Issuer != e.idp.Issuer || u.ID != testUserID ||
		u.Email != "alice@example.com" || !u.EmailVerified || u.Name != "Alice" || u.Claims["name"] != "Alice" {
		t.Errorf("user = %+v", u)
	}
	if len(e.issuer.calls) != 1 || e.issuer.calls[0].extra["role"] != "admin-alice" {
		t.Errorf("issuer calls = %+v", e.issuer.calls)
	}
	if e.logins.Len() != 0 {
		t.Error("login was not consumed")
	}
}

// The full path through the real Authorizer, including a refresh.
func TestLoginWithAuthorizer(t *testing.T) {
	a, err := auth.New(t.Context(), auth.WithRefreshTokenStore(auth.NewMemoryRefreshTokenStore()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	e := newEnv(t, WithTokenIssuer(a))
	e.linkIdentity("alice")
	res, err := e.finish(e.visit(e.beginLogin()))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := a.Refresh(t.Context(), res.Tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := a.VerifyAccessToken(t.Context(), pair.AccessToken); err != nil || c.Subject != "alice" {
		t.Errorf("claims = %+v, %v", c, err)
	}
}

func TestLoginWithoutTokenIssuer(t *testing.T) {
	e := newEnv(t, WithTokenIssuer(nil))
	e.linkIdentity("alice")
	res, err := e.finish(e.visit(e.beginLogin()))
	if err != nil || res.Subject != "alice" || res.Tokens != nil {
		t.Errorf("result = %+v, %v", res, err)
	}
}

func TestAuthorizationURL(t *testing.T) {
	e := newEnv(t)
	p := e.provider()
	p.Scopes = []string{"email", "groups"}
	p.AuthParams = map[string]string{"prompt": "select_account"}
	e.c = e.newClient(WithConfig(Config{Providers: []Provider{p}, LoginTTL: time.Minute}))
	r1, r2 := e.beginLogin(), e.beginLogin()
	u, err := url.Parse(r1.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"client_id": "client", "redirect_uri": testCallback, "response_type": "code", "state": r1.State,
		"scope": "openid email groups", "prompt": "select_account", "code_challenge_method": "S256",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if strings.Contains(r1.URL, r1.BrowserToken) {
		t.Error("browser token leaked into the URL")
	}
	q2, _ := url.Parse(r2.URL)
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if q.Get(k) == "" || q.Get(k) == q2.Query().Get(k) {
			t.Errorf("%s is empty or repeated", k)
		}
	}
	if want := e.clock.Now().Add(time.Minute); !r1.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", r1.ExpiresAt, want)
	}
}

func TestUnlinkedLogin(t *testing.T) {
	e := newEnv(t)
	// A local user named like the provider's ID must not be signed in.
	if err := e.identities.CreateIdentity(t.Context(), Identity{Issuer: "https://other.example.com", ExternalID: testUserID, Subject: "victim"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.finish(e.visit(e.beginLogin())); !errors.Is(err, ErrNotLinked) {
		t.Errorf("err = %v, want ErrNotLinked", err)
	}
	if len(e.issuer.calls) != 0 {
		t.Error("tokens were issued")
	}
}

func TestProvisioning(t *testing.T) {
	var calls int
	e := newEnv(t, WithUserProvisioner(func(_ context.Context, u ExternalUser) (string, error) {
		calls++
		return "new-" + u.ID, nil
	}))
	for i, created := range []bool{true, false} {
		res, err := e.finish(e.visit(e.beginLogin()))
		if err != nil {
			t.Fatal(err)
		}
		if res.Created != created || res.Subject != "new-"+testUserID || res.Tokens == nil {
			t.Errorf("login %d: %+v", i, res)
		}
	}
	if calls != 1 {
		t.Errorf("provisioner called %d times", calls)
	}
	ids, err := e.c.ListIdentities(t.Context(), "new-"+testUserID)
	if err != nil || len(ids) != 1 || ids[0].Email != "alice@example.com" || !ids[0].CreatedAt.Equal(e.clock.Now()) {
		t.Errorf("identities = %+v, %v", ids, err)
	}
}

func TestProvisioningRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		subject string
		err     error
	}{"error": {"", auth.ErrInvalidCredentials}, "empty subject": {"", nil}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, WithUserProvisioner(func(context.Context, ExternalUser) (string, error) { return tc.subject, tc.err }))
			_, err := e.finish(e.visit(e.beginLogin()))
			if err == nil || (tc.err != nil && !errors.Is(err, tc.err)) {
				t.Errorf("err = %v", err)
			}
			if len(e.issuer.calls) != 0 {
				t.Error("tokens were issued")
			}
		})
	}
}

// Racing first logins must all end up on the account that was linked.
func TestProvisioningRace(t *testing.T) {
	const n = 8
	var seq atomic.Int64
	var arrived sync.WaitGroup
	arrived.Add(n)
	e := newEnv(t, WithUserProvisioner(func(context.Context, ExternalUser) (string, error) {
		arrived.Done()
		arrived.Wait() // every login has found no identity
		return "user-" + string(rune('a'+seq.Add(1))), nil
	}))
	cbs := make([]Callback, n)
	for i := range cbs {
		cbs[i] = e.visit(e.beginLogin())
	}
	results := make([]*Result, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			res, err := e.finish(cbs[i])
			if err != nil {
				t.Errorf("login %d: %v", i, err)
				return
			}
			results[i] = res
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	created := 0
	for _, r := range results {
		if r.Subject != results[0].Subject {
			t.Errorf("subjects differ: %q and %q", r.Subject, results[0].Subject)
		}
		if r.Created {
			created++
		}
	}
	if created != 1 {
		t.Errorf("%d logins report creating the account", created)
	}
}

func TestLink(t *testing.T) {
	e := newEnv(t)
	for range 2 { // linking again is not an error
		res, err := e.finish(e.visit(e.beginLink("alice")))
		if err != nil {
			t.Fatal(err)
		}
		if res.Action != ActionLink || res.Subject != "alice" || res.Tokens != nil || res.Created {
			t.Errorf("result = %+v", res)
		}
	}
	if _, err := e.finish(e.visit(e.beginLink("bob"))); !errors.Is(err, ErrIdentityExists) {
		t.Errorf("linking to a second user: %v", err)
	}
	if res, err := e.finish(e.visit(e.beginLogin())); err != nil || res.Subject != "alice" {
		t.Errorf("login = %+v, %v", res, err)
	}

	if err := e.c.Unlink(t.Context(), "bob", e.idp.Issuer, testUserID); !errors.Is(err, ErrIdentityNotFound) {
		t.Errorf("unlinking another user's identity: %v", err)
	}
	if err := e.c.Unlink(t.Context(), "alice", e.idp.Issuer, testUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.finish(e.visit(e.beginLogin())); !errors.Is(err, ErrNotLinked) {
		t.Errorf("login after unlinking: %v", err)
	}
}

func TestBeginErrors(t *testing.T) {
	e := newEnv(t)
	if _, err := e.c.BeginLogin(t.Context(), "nope"); !errors.Is(err, ErrUnknownProvider) {
		t.Errorf("unknown provider: %v", err)
	}
	if _, err := e.c.BeginLink(t.Context(), "idp", ""); err == nil {
		t.Error("empty subject accepted")
	}
	e.c = e.newClient(WithLoginStore(stubLoginStore{saveErr: errBoom}))
	if _, err := e.c.BeginLogin(t.Context(), "idp"); !errors.Is(err, errBoom) {
		t.Errorf("store failure: %v", err)
	}
}

func TestInvalidLogin(t *testing.T) {
	for name, edit := range map[string]func(*env, *Callback){
		"wrong state":      func(_ *env, cb *Callback) { cb.State = "x" },
		"no state":         func(_ *env, cb *Callback) { cb.State = "" },
		"no browser token": func(_ *env, cb *Callback) { cb.BrowserToken = "" },
		"no code":          func(_ *env, cb *Callback) { cb.Code = "" },
		"expired":          func(e *env, _ *Callback) { e.clock.Advance(10 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.linkIdentity("alice")
			cb := e.visit(e.beginLogin())
			edit(e, &cb)
			if _, err := e.finish(cb); !errors.Is(err, ErrInvalidLogin) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// A callback delivered to another browser must fail there, and must not stop
// the browser that began the login from finishing it.
func TestOtherBrowser(t *testing.T) {
	e := newEnv(t)
	e.linkIdentity("alice")
	cb := e.visit(e.beginLogin())
	stolen := cb
	stolen.BrowserToken = e.beginLogin().BrowserToken
	if _, err := e.finish(stolen); !errors.Is(err, ErrInvalidLogin) {
		t.Errorf("other browser: %v", err)
	}
	if _, err := e.finish(cb); err != nil {
		t.Errorf("original browser: %v", err)
	}
}

func TestFinishOnce(t *testing.T) {
	e := newEnv(t)
	e.linkIdentity("alice")
	cb := e.visit(e.beginLogin())
	var ok, invalid atomic.Int64
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			switch _, err := e.finish(cb); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrInvalidLogin):
				invalid.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || invalid.Load() != 9 {
		t.Errorf("%d succeeded, %d invalid", ok.Load(), invalid.Load())
	}
}

func TestLoginStoreFailures(t *testing.T) {
	e := newEnv(t)
	cb := Callback{State: "s", BrowserToken: "b", Code: "c"}
	for name, tc := range map[string]struct {
		store stubLoginStore
		want  error // nil means any error but ErrInvalidLogin
	}{
		"consume fails":           {stubLoginStore{consumeErr: errBoom}, errBoom},
		"corrupt data":            {stubLoginStore{data: []byte("{")}, nil},
		"ignores expiry":          {stubLoginStore{data: []byte(`{"provider":"idp","exp":"2001-01-01T00:00:00Z"}`)}, ErrInvalidLogin},
		"provider since removed":  {stubLoginStore{data: []byte(`{"provider":"old","exp":"2999-01-01T00:00:00Z"}`)}, ErrInvalidLogin},
		"wrapped not-found error": {stubLoginStore{consumeErr: errors.Join(errBoom, ErrLoginNotFound)}, ErrInvalidLogin},
	} {
		t.Run(name, func(t *testing.T) {
			e.c = e.newClient(WithLoginStore(tc.store))
			_, err := e.finish(cb)
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (err == nil || errors.Is(err, ErrInvalidLogin)) {
				t.Errorf("err = %v, want an internal error", err)
			}
		})
	}
}

func TestInternalFailures(t *testing.T) {
	provision := WithUserProvisioner(func(context.Context, ExternalUser) (string, error) { return "alice", nil })
	for name, opts := range map[string][]Option{
		"lookup": {WithIdentityStore(&failingIdentityStore{lookupErr: errBoom})},
		"create": {provision, WithIdentityStore(&failingIdentityStore{IdentityStore: NewMemoryIdentityStore(), createErr: errBoom})},
		"claims": {provision, WithClaimsProvider(func(context.Context, string) (map[string]any, error) { return nil, errBoom })},
		"issuer": {provision, WithTokenIssuer(&fakeIssuer{err: errBoom})},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, opts...)
			if _, err := e.finish(e.visit(e.beginLogin())); !errors.Is(err, errBoom) {
				t.Errorf("err = %v", err)
			}
		})
	}
	t.Run("identity vanishes after conflict", func(t *testing.T) {
		e := newEnv(t, WithIdentityStore(&failingIdentityStore{IdentityStore: NewMemoryIdentityStore(), createErr: ErrIdentityExists}))
		if _, err := e.finish(e.visit(e.beginLink("alice"))); !errors.Is(err, ErrIdentityNotFound) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("list", func(t *testing.T) {
		e := newEnv(t, WithIdentityStore(&failingIdentityStore{listErr: errBoom}))
		if _, err := e.c.ListIdentities(t.Context(), "alice"); !errors.Is(err, errBoom) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestCallbackErrors(t *testing.T) {
	for code, want := range map[string]error{
		"access_denied":           ErrLoginDeclined,
		"interaction_required":    ErrLoginDeclined,
		"server_error":            ErrProviderUnavailable,
		"temporarily_unavailable": ErrProviderUnavailable,
		"invalid_scope":           nil,
	} {
		t.Run(code, func(t *testing.T) {
			e := newEnv(t)
			r := e.beginLogin()
			_, err := e.finish(Callback{State: r.State, BrowserToken: r.BrowserToken, Error: code})
			if err == nil || !strings.Contains(err.Error(), code) {
				t.Fatalf("err = %v", err)
			}
			for _, sentinel := range []error{ErrLoginDeclined, ErrProviderUnavailable} {
				if errors.Is(err, sentinel) != (sentinel == want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, sentinel, sentinel != want)
				}
			}
		})
	}
}

func TestCallbackIssuer(t *testing.T) {
	for name, tc := range map[string]struct {
		advertised bool
		iss        func(string) string
		ok         bool
	}{
		"matching":               {false, func(s string) string { return s }, true},
		"mismatch":               {false, func(string) string { return "https://evil.example.com" }, false},
		"advertised and missing": {true, func(string) string { return "" }, false},
		"advertised and present": {true, func(s string) string { return s }, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.linkIdentity("alice")
			e.idp.Update(func(s *fakeidp.Server) {
				s.EditMetadata = func(m map[string]any) {
					m["authorization_response_iss_parameter_supported"] = tc.advertised
				}
			})
			cb := e.visit(e.beginLogin())
			cb.Issuer = tc.iss(e.idp.Issuer)
			_, err := e.finish(cb)
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func BenchmarkBeginLogin(b *testing.B) {
	idp := fakeidp.New("https://idp.example.com", "client", "", nil)
	c, err := New(
		WithProvider(Provider{Name: "idp", Issuer: idp.Issuer, ClientID: "client", RedirectURL: testCallback}),
		WithIdentityStore(NewMemoryIdentityStore()),
		WithLoginStore(stubLoginStore{}),
		WithHTTPClient(&http.Client{Transport: handlerTransport{idp}}),
	)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := c.BeginLogin(b.Context(), "idp"); err != nil {
			b.Fatal(err)
		}
	}
}
