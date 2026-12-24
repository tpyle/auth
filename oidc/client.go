package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/tpyle/auth/v2"
	"golang.org/x/oauth2"
)

// Client logs users in through OpenID Connect providers. It is safe for
// concurrent use. Create it with [New].
type Client struct {
	s         *settings
	providers map[string]*provider
	// secure is whether callbacks arrive over https.
	secure bool
}

// New validates the options and returns a [Client]. At least one provider
// ([WithProvider] or [WithConfig]) and [WithIdentityStore] are required.
//
// New does not contact the providers. Each one's discovery document is
// fetched when it is first used and kept for the life of the Client, so an
// unreachable provider does not stop the application from starting.
func New(opts ...Option) (*Client, error) {
	s, err := buildSettings(opts)
	if err != nil {
		return nil, err
	}
	c := &Client{s: s, providers: map[string]*provider{}}
	for _, p := range s.Providers {
		c.providers[p.Name] = newProvider(p, s.httpClient, s.now)
		u, _ := url.Parse(p.RedirectURL) // checked by Validate
		c.secure = u.Scheme == "https"   // the same for every provider
	}
	return c, nil
}

// Action is what a trip to a provider is for.
type Action string

// Actions.
const (
	// ActionLogin signs a user in. See [Client.BeginLogin].
	ActionLogin Action = "login"
	// ActionLink adds an identity to a signed-in user. See
	// [Client.BeginLink].
	ActionLink Action = "link"
)

// Redirect is the result of a Begin method. Pass it to [Client.SendRedirect],
// or set [Client.Cookie] on a response and have the page navigate to URL.
type Redirect struct {
	// URL is the provider's login page, with the request's parameters.
	URL string
	// State identifies the login. The provider returns it in the callback.
	State string
	// BrowserToken is the secret that ties the login to the browser. It must
	// only be sent to the browser that began the login, in a cookie.
	BrowserToken string
	// ExpiresAt is when the login can no longer be finished.
	ExpiresAt time.Time
}

// loginRecord is what the LoginStore holds.
type loginRecord struct {
	Action   Action `json:"action"`
	Provider string `json:"provider"`
	// Subject is who an identity will be linked to. Empty for a login.
	Subject   string    `json:"sub,omitempty"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
	ExpiresAt time.Time `json:"exp"`
}

// storeKey is the LoginStore key for a login. Because it covers the browser
// token, a callback from another browser looks up a different key: it can
// neither finish nor cancel the login.
func storeKey(state, browserToken string) string {
	// The length of state is fixed by the hash, so the parts are unambiguous.
	inner := sha256.Sum256([]byte(state))
	sum := sha256.Sum256(append(inner[:], browserToken...))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// BeginLogin starts a login with the named provider. It needs no
// authentication and stores a record for every call, so rate-limit the
// endpoint that calls it.
//
// It returns [ErrUnknownProvider] if there is no such provider and an error
// wrapping [ErrProviderUnavailable] if the provider cannot be reached.
func (c *Client) BeginLogin(ctx context.Context, providerName string) (*Redirect, error) {
	return c.begin(ctx, providerName, ActionLogin, "")
}

// BeginLink starts linking an account at the named provider to subject, who
// must already be authenticated (for example, by
// [auth.Authorizer.RequireAuthHandler]). Once linked, the identity can sign
// subject in.
//
// The user is remembered from this call, so the callback does not need to be
// authenticated. If the application authenticates with cookies, protect the
// endpoint against CSRF like any other that changes the account.
func (c *Client) BeginLink(ctx context.Context, providerName, subject string) (*Redirect, error) {
	if subject == "" {
		return nil, errors.New("oidc: subject must not be empty")
	}
	return c.begin(ctx, providerName, ActionLink, subject)
}

func (c *Client) begin(ctx context.Context, providerName string, action Action, subject string) (*Redirect, error) {
	p, ok := c.providers[providerName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, providerName)
	}
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	rec := loginRecord{
		Action:    action,
		Provider:  providerName,
		Subject:   subject,
		Nonce:     rand.Text(),
		Verifier:  oauth2.GenerateVerifier(),
		ExpiresAt: c.s.now().Add(c.s.LoginTTL),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("oidc: encoding login: %w", err)
	}
	state, token := rand.Text(), rand.Text()
	if err := c.s.logins.SaveLogin(ctx, storeKey(state, token), data, rec.ExpiresAt); err != nil {
		return nil, fmt.Errorf("oidc: saving login: %w", err)
	}
	return &Redirect{
		URL:          p.authCodeURL(d, state, rec.Nonce, rec.Verifier),
		State:        state,
		BrowserToken: token,
		ExpiresAt:    rec.ExpiresAt,
	}, nil
}

// Callback is a request to the redirect URL. Get it from a request with
// [Client.CallbackFromRequest].
type Callback struct {
	// State, Code, Issuer and Error are the "state", "code", "iss" and
	// "error" query parameters.
	State, Code, Issuer, Error string
	// BrowserToken is the value of the login's cookie.
	BrowserToken string
}

// Result is a finished login or link.
type Result struct {
	// Action is which of the two it was.
	Action Action
	// Subject is the local user who logged in, or whose identity was linked.
	Subject string
	// Created is true if a [UserProvisioner] supplied the account during this
	// login.
	Created bool
	// Identity is the identity that was used or linked.
	Identity Identity
	// User is what the provider said about the user.
	User ExternalUser
	// Tokens is a new token pair (a new refresh-token family). It is nil
	// after a link, since the user is already signed in, and if there is no
	// [TokenIssuer].
	Tokens *auth.TokenPair
}

// Finish handles the provider's redirect back to the application, for logins
// and links alike. Each login can be finished once, successfully or not.
//
// Errors to expect from ordinary use are [ErrInvalidLogin],
// [ErrLoginDeclined], [ErrProviderUnavailable], [ErrNotLinked] (login only)
// and [ErrIdentityExists] (link only: the identity belongs to someone else).
// Linking an identity the user already has succeeds.
//
// [auth.ErrInvalidCredentials] means the provider's answer failed
// verification. The reason is logged at debug level. Any other error is an
// internal failure, a misconfiguration, or came from the [UserProvisioner].
func (c *Client) Finish(ctx context.Context, cb Callback) (*Result, error) {
	rec, err := c.consumeLogin(ctx, cb)
	if err != nil {
		return nil, err
	}
	user, err := c.verify(ctx, rec, cb)
	if err != nil {
		var re *rejectedError
		if errors.As(err, &re) {
			c.s.logger.DebugContext(ctx, "oidc: callback refused", "provider", rec.Provider, "reason", re.Error())
			return nil, auth.ErrInvalidCredentials
		}
		return nil, err
	}

	res := &Result{Action: rec.Action, User: *user}
	if rec.Action == ActionLink {
		res.Identity, err = c.link(ctx, rec.Subject, user)
	} else {
		res.Identity, res.Created, err = c.resolve(ctx, user)
	}
	if err != nil {
		return nil, err
	}
	res.Subject = res.Identity.Subject
	if rec.Action == ActionLogin && c.s.issuer != nil {
		if res.Tokens, err = c.issue(ctx, res.Subject); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// consumeLogin takes the login a callback belongs to out of the store.
func (c *Client) consumeLogin(ctx context.Context, cb Callback) (*loginRecord, error) {
	if cb.State == "" || cb.BrowserToken == "" {
		return nil, ErrInvalidLogin
	}
	now := c.s.now()
	data, err := c.s.logins.ConsumeLogin(ctx, storeKey(cb.State, cb.BrowserToken), now)
	if errors.Is(err, ErrLoginNotFound) {
		return nil, ErrInvalidLogin
	}
	if err != nil {
		return nil, fmt.Errorf("oidc: consuming login: %w", err)
	}
	var rec loginRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("oidc: decoding login: %w", err)
	}
	// The store is trusted to expire logins, but the time is checked again so
	// a store that ignores now cannot extend the window.
	if !now.Before(rec.ExpiresAt) {
		return nil, ErrInvalidLogin
	}
	return &rec, nil
}

// verify checks the callback and turns its code into a verified user.
func (c *Client) verify(ctx context.Context, rec *loginRecord, cb Callback) (*ExternalUser, error) {
	p, ok := c.providers[rec.Provider]
	if !ok {
		// Removed from the configuration while the user was away.
		return nil, ErrInvalidLogin
	}
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	// RFC 9207: stops one provider from passing on a code (or error) that
	// another one issued.
	if (cb.Issuer != "" || d.requireIss) && cb.Issuer != p.cfg.Issuer {
		return nil, rejected("callback has issuer %q, want %q", cb.Issuer, p.cfg.Issuer)
	}
	if cb.Error != "" {
		return nil, callbackError(rec.Provider, cb.Error)
	}
	if cb.Code == "" {
		return nil, ErrInvalidLogin
	}
	return p.exchange(ctx, d, cb.Code, rec.Nonce, rec.Verifier)
}

// callbackError maps an authorization error code (RFC 6749 section 4.1.2.1
// and OpenID Connect Core section 3.1.2.6) to an error.
func callbackError(provider, code string) error {
	switch code {
	case "access_denied", "login_required", "consent_required", "interaction_required", "account_selection_required":
		return fmt.Errorf("%w: %s", ErrLoginDeclined, code)
	case "server_error", "temporarily_unavailable":
		return fmt.Errorf("%w: %q reported %s", ErrProviderUnavailable, provider, code)
	}
	return fmt.Errorf("oidc: provider %q refused the authorization request: %q", provider, code)
}

// resolve finds the identity for a login, creating an account for it if
// allowed. created reports whether it did.
func (c *Client) resolve(ctx context.Context, u *ExternalUser) (id Identity, created bool, err error) {
	id, err = c.s.identities.LookupIdentity(ctx, u.Issuer, u.ID)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, ErrIdentityNotFound) {
		return Identity{}, false, fmt.Errorf("oidc: looking up identity: %w", err)
	}
	if c.s.provisioner == nil {
		return Identity{}, false, ErrNotLinked
	}
	subject, err := c.s.provisioner(ctx, *u)
	if err != nil {
		return Identity{}, false, fmt.Errorf("oidc: provisioning user: %w", err)
	}
	if subject == "" {
		return Identity{}, false, errors.New("oidc: UserProvisioner returned an empty subject")
	}
	id, existed, err := c.createIdentity(ctx, subject, u)
	return id, err == nil && !existed, err
}

// link adds the identity to subject.
func (c *Client) link(ctx context.Context, subject string, u *ExternalUser) (Identity, error) {
	id, _, err := c.createIdentity(ctx, subject, u)
	if err != nil {
		return Identity{}, err
	}
	if id.Subject != subject {
		return Identity{}, ErrIdentityExists
	}
	return id, nil
}

// createIdentity links u to subject. If u is already linked, possibly to
// someone else, it returns the existing identity and existed is true.
func (c *Client) createIdentity(ctx context.Context, subject string, u *ExternalUser) (id Identity, existed bool, err error) {
	id = Identity{Issuer: u.Issuer, ExternalID: u.ID, Subject: subject, Email: u.Email, CreatedAt: c.s.now()}
	err = c.s.identities.CreateIdentity(ctx, id)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, ErrIdentityExists) {
		return Identity{}, false, fmt.Errorf("oidc: creating identity: %w", err)
	}
	if id, err = c.s.identities.LookupIdentity(ctx, u.Issuer, u.ID); err != nil {
		return Identity{}, false, fmt.Errorf("oidc: looking up identity: %w", err)
	}
	return id, true, nil
}

func (c *Client) issue(ctx context.Context, subject string) (*auth.TokenPair, error) {
	var extra map[string]any
	if c.s.claimsProvider != nil {
		var err error
		if extra, err = c.s.claimsProvider(ctx, subject); err != nil {
			return nil, fmt.Errorf("oidc: claims provider: %w", err)
		}
	}
	pair, err := c.s.issuer.IssueTokenPair(ctx, subject, extra)
	if err != nil {
		return nil, fmt.Errorf("oidc: issuing tokens: %w", err)
	}
	return pair, nil
}

// ListIdentities returns the identities linked to subject, for example to let
// the user review and unlink them.
func (c *Client) ListIdentities(ctx context.Context, subject string) ([]Identity, error) {
	ids, err := c.s.identities.ListIdentities(ctx, subject)
	if err != nil {
		return nil, fmt.Errorf("oidc: listing identities: %w", err)
	}
	return ids, nil
}

// Unlink removes an identity from subject, so it can no longer sign them in.
// It returns an error wrapping [ErrIdentityNotFound] if subject has no such
// identity.
//
// Unlink does not check that the user has another way to log in, which only
// the application knows, and does not end existing sessions (see
// [auth.Authorizer.RevokeAllSessions]).
func (c *Client) Unlink(ctx context.Context, subject, issuer, externalID string) error {
	if err := c.s.identities.DeleteIdentity(ctx, subject, issuer, externalID); err != nil {
		return fmt.Errorf("oidc: unlinking identity: %w", err)
	}
	return nil
}
