package oidc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/tpyle/auth/oidc/internal/fakeidp"
	"github.com/tpyle/auth/v2"
)

const (
	testCallback = "https://app.example.com/callback"
	testUserID   = "idp-user-1"
)

var errBoom = errors.New("boom")

// fakeClock is a manually advanced time source.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type issueCall struct {
	subject string
	extra   map[string]any
}

// fakeIssuer records IssueTokenPair calls.
type fakeIssuer struct {
	mu    sync.Mutex
	calls []issueCall
	err   error
}

func (f *fakeIssuer) IssueTokenPair(_ context.Context, subject string, extra map[string]any) (*auth.TokenPair, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, issueCall{subject, extra})
	if f.err != nil {
		return nil, f.err
	}
	return &auth.TokenPair{AccessToken: "access-" + subject}, nil
}

// env is a Client wired to memory stores and a fake provider named "idp".
type env struct {
	t          *testing.T
	c          *Client
	idp        *fakeidp.Server
	http       *http.Client // trusts the provider's certificate
	identities *MemoryIdentityStore
	logins     *MemoryLoginStore
	issuer     *fakeIssuer
	clock      *fakeClock
}

func newEnv(t *testing.T, opts ...Option) *env {
	t.Helper()
	e := &env{
		t:          t,
		identities: NewMemoryIdentityStore(),
		logins:     NewMemoryLoginStore(),
		issuer:     &fakeIssuer{},
		clock:      &fakeClock{t: time.Now().Truncate(time.Second)},
	}
	e.idp = fakeidp.New("", "client", "s3cret&/+", map[string]any{
		"sub": testUserID, "email": "alice@example.com", "email_verified": true, "name": "Alice",
	})
	e.idp.Now = e.clock.Now
	srv := httptest.NewTLSServer(e.idp)
	t.Cleanup(srv.Close)
	e.idp.Update(func(s *fakeidp.Server) { s.Issuer = srv.URL })
	e.http = srv.Client()
	e.c = e.newClient(opts...)
	return e
}

func (e *env) provider() Provider {
	return Provider{
		Name: "idp", Issuer: e.idp.Issuer, ClientID: "client", ClientSecret: "s3cret&/+", RedirectURL: testCallback,
	}
}

func (e *env) newClient(opts ...Option) *Client {
	e.t.Helper()
	base := []Option{
		WithConfig(Config{Providers: []Provider{e.provider()}, LoginTTL: 10 * time.Minute}),
		WithIdentityStore(e.identities),
		WithLoginStore(e.logins),
		WithTokenIssuer(e.issuer),
		WithHTTPClient(e.http),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithClock(e.clock.Now),
	}
	c, err := New(append(base, opts...)...)
	if err != nil {
		e.t.Fatalf("New: %v", err)
	}
	return c
}

// linkIdentity links the provider's user to subject directly in the store.
func (e *env) linkIdentity(subject string) {
	e.t.Helper()
	if err := e.identities.CreateIdentity(e.t.Context(), Identity{Issuer: e.idp.Issuer, ExternalID: testUserID, Subject: subject}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) beginLogin() *Redirect {
	e.t.Helper()
	r, err := e.c.BeginLogin(e.t.Context(), "idp")
	if err != nil {
		e.t.Fatalf("BeginLogin: %v", err)
	}
	return r
}

func (e *env) beginLink(subject string) *Redirect {
	e.t.Helper()
	r, err := e.c.BeginLink(e.t.Context(), "idp", subject)
	if err != nil {
		e.t.Fatalf("BeginLink: %v", err)
	}
	return r
}

// visit logs in at the provider and returns the callback it sends.
func (e *env) visit(r *Redirect) Callback {
	e.t.Helper()
	hc := *e.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(r.URL)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize = %d, Location %q", resp.StatusCode, loc)
	}
	q := loc.Query()
	return Callback{State: q.Get("state"), Code: q.Get("code"), BrowserToken: r.BrowserToken}
}

func (e *env) finish(cb Callback) (*Result, error) {
	return e.c.Finish(e.t.Context(), cb)
}

// failingIdentityStore wraps an IdentityStore with injectable errors.
type failingIdentityStore struct {
	IdentityStore
	lookupErr, createErr, listErr error
}

func (s *failingIdentityStore) LookupIdentity(ctx context.Context, iss, id string) (Identity, error) {
	if s.lookupErr != nil {
		return Identity{}, s.lookupErr
	}
	return s.IdentityStore.LookupIdentity(ctx, iss, id)
}

func (s *failingIdentityStore) CreateIdentity(ctx context.Context, id Identity) error {
	if s.createErr != nil {
		return s.createErr
	}
	return s.IdentityStore.CreateIdentity(ctx, id)
}

func (s *failingIdentityStore) ListIdentities(ctx context.Context, subject string) ([]Identity, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.IdentityStore.ListIdentities(ctx, subject)
}

// stubLoginStore returns fixed results.
type stubLoginStore struct {
	saveErr, consumeErr error
	data                []byte
}

func (s stubLoginStore) SaveLogin(context.Context, string, []byte, time.Time) error { return s.saveErr }

func (s stubLoginStore) ConsumeLogin(context.Context, string, time.Time) ([]byte, error) {
	return s.data, s.consumeErr
}
