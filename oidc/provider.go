package oidc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ExternalUser is a user as described by a provider's verified ID token.
type ExternalUser struct {
	// Provider is the [Provider.Name] the user logged in with.
	Provider string
	// Issuer is the [Provider.Issuer].
	Issuer string
	// ID is the "sub" claim, unique within the issuer.
	ID string
	// Email is the "email" claim, if any.
	Email string
	// EmailVerified is the "email_verified" claim: whether the provider says
	// it checked that the user controls Email. It is only as trustworthy as
	// the provider.
	EmailVerified bool
	// Name is the "name" claim, if any.
	Name string
	// Claims holds every claim in the ID token. Values are decoded from JSON,
	// so numbers are float64, arrays are []any and objects are
	// map[string]any.
	Claims map[string]any
}

// asymmetricAlgs are the ID token signature algorithms accepted when a
// provider advertises them. "none" and the HMAC algorithms are left out.
var asymmetricAlgs = []string{
	gooidc.RS256, gooidc.RS384, gooidc.RS512,
	gooidc.ES256, gooidc.ES384, gooidc.ES512,
	gooidc.PS256, gooidc.PS384, gooidc.PS512,
	gooidc.EdDSA,
}

// provider is a configured Provider and its lazily discovered endpoints.
type provider struct {
	cfg    Provider
	client *http.Client
	now    func() time.Time

	// lock is a mutex, held as a channel element so that waiting for it can
	// be cancelled. It guards disc, which is nil until discovery succeeds.
	lock chan struct{}
	disc *discovered
}

// discovered is what a provider's discovery document says.
type discovered struct {
	oauth      oauth2.Config
	keys       gooidc.KeySet
	algs       []string
	requireIss bool
}

func newProvider(cfg Provider, client *http.Client, now func() time.Time) *provider {
	scopes := slices.Clone(cfg.Scopes)
	if len(scopes) == 0 {
		scopes = []string{gooidc.ScopeOpenID, "email", "profile"}
	}
	if !slices.Contains(scopes, gooidc.ScopeOpenID) {
		scopes = append([]string{gooidc.ScopeOpenID}, scopes...)
	}
	cfg.Scopes = scopes
	cfg.AuthParams = maps.Clone(cfg.AuthParams)
	return &provider{cfg: cfg, client: client, now: now, lock: make(chan struct{}, 1)}
}

// discover returns the provider's endpoints, fetching the discovery document
// on first use. Only success is remembered, so a provider that was down is
// tried again on the next call.
func (p *provider) discover(ctx context.Context) (*discovered, error) {
	select {
	case p.lock <- struct{}{}:
		defer func() { <-p.lock }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if p.disc != nil {
		return p.disc, nil
	}
	gp, err := gooidc.NewProvider(gooidc.ClientContext(ctx, p.client), p.cfg.Issuer)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var mismatch *gooidc.IssuerMismatchError
		if errors.As(err, &mismatch) {
			return nil, fmt.Errorf("oidc: provider %q: %w", p.cfg.Name, err)
		}
		return nil, fmt.Errorf("%w: discovering %q: %w", ErrProviderUnavailable, p.cfg.Name, err)
	}
	var meta struct {
		JWKSURL     string   `json:"jwks_uri"`
		Algs        []string `json:"id_token_signing_alg_values_supported"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
		RequireIss  bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if err := gp.Claims(&meta); err != nil {
		return nil, fmt.Errorf("oidc: provider %q: decoding discovery document: %w", p.cfg.Name, err)
	}
	endpoint := gp.Endpoint()
	for _, u := range []string{endpoint.AuthURL, endpoint.TokenURL, meta.JWKSURL} {
		if _, err := checkURL(u); err != nil {
			return nil, fmt.Errorf("oidc: provider %q: discovered endpoint %w", p.cfg.Name, err)
		}
	}
	endpoint.AuthStyle = authStyle(p.cfg.ClientSecret, meta.AuthMethods)
	p.disc = &discovered{
		oauth: oauth2.Config{
			ClientID:     p.cfg.ClientID,
			ClientSecret: p.cfg.ClientSecret,
			Endpoint:     endpoint,
			RedirectURL:  p.cfg.RedirectURL,
			Scopes:       p.cfg.Scopes,
		},
		// The key set outlives this request, so it must not hold its context.
		keys: gooidc.NewRemoteKeySet(gooidc.ClientContext(context.Background(), p.client), meta.JWKSURL),
		algs: slices.DeleteFunc(meta.Algs, func(a string) bool {
			return !slices.Contains(asymmetricAlgs, a)
		}),
		requireIss: meta.RequireIss,
	}
	return p.disc, nil
}

// authStyle picks how the client authenticates to the token endpoint.
// Choosing from metadata, rather than letting oauth2 try both, matters
// because some providers invalidate the code on the first failed attempt.
func authStyle(secret string, methods []string) oauth2.AuthStyle {
	if secret == "" {
		return oauth2.AuthStyleInParams // sends only the client ID
	}
	// client_secret_basic is the default when the provider lists nothing.
	if len(methods) == 0 || slices.Contains(methods, "client_secret_basic") ||
		!slices.Contains(methods, "client_secret_post") {
		return oauth2.AuthStyleInHeader
	}
	return oauth2.AuthStyleInParams
}

func (p *provider) authCodeURL(d *discovered, state, nonce, verifier string) string {
	opts := []oauth2.AuthCodeOption{gooidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	for k, v := range p.cfg.AuthParams {
		opts = append(opts, oauth2.SetAuthURLParam(k, v))
	}
	return d.oauth.AuthCodeURL(state, opts...)
}

// rejectedError marks a callback that failed verification, as opposed to a
// failure to verify it.
type rejectedError struct{ err error }

func (e *rejectedError) Error() string { return e.err.Error() }

func rejected(format string, args ...any) error {
	return &rejectedError{fmt.Errorf(format, args...)}
}

// exchange redeems an authorization code and verifies the ID token. It
// returns a *rejectedError if the code or token is not valid.
func (p *provider) exchange(ctx context.Context, d *discovered, code, nonce, verifier string) (*ExternalUser, error) {
	tok, err := d.oauth.Exchange(gooidc.ClientContext(ctx, p.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, p.exchangeError(ctx, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, fmt.Errorf("oidc: provider %q returned no ID token", p.cfg.Name)
	}

	keys := &recordingKeySet{KeySet: d.keys}
	idToken, err := gooidc.NewVerifier(p.cfg.Issuer, keys, &gooidc.Config{
		ClientID:             p.cfg.ClientID,
		SupportedSigningAlgs: d.algs,
		Now:                  p.now,
	}).Verify(ctx, raw)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if keys.fetchErr != nil {
			return nil, fmt.Errorf("%w: %q signing keys: %w", ErrProviderUnavailable, p.cfg.Name, keys.fetchErr)
		}
		return nil, rejected("ID token: %w", err)
	}
	// go-oidc leaves the nonce and authorized party to its caller.
	if idToken.Nonce != nonce {
		return nil, rejected("ID token has the wrong nonce")
	}
	if idToken.Subject == "" {
		return nil, rejected("ID token has no sub claim")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return nil, rejected("ID token claims: %w", err)
	}
	azp, hasAZP := claims["azp"]
	if (hasAZP && azp != p.cfg.ClientID) || (!hasAZP && len(idToken.Audience) > 1) {
		return nil, rejected("ID token was issued to another client (azp %v)", azp)
	}

	u := &ExternalUser{
		Provider: p.cfg.Name,
		// Not the iss claim, which Google may send without its scheme.
		Issuer: p.cfg.Issuer,
		ID:     idToken.Subject,
		Claims: claims,
	}
	u.Email, _ = claims["email"].(string)
	u.Name, _ = claims["name"].(string)
	// Some providers, such as Amazon Cognito, send a string.
	u.EmailVerified = claims["email_verified"] == true || claims["email_verified"] == "true"
	return u, nil
}

// exchangeError classifies a token endpoint failure. The response body is
// left out of the error because its contents are up to the provider.
func (p *provider) exchangeError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		switch {
		case re.ErrorCode == "invalid_grant":
			return rejected("provider refused the authorization code")
		case re.Response.StatusCode >= 500 || re.Response.StatusCode == http.StatusTooManyRequests:
			return fmt.Errorf("%w: %q token endpoint: %s", ErrProviderUnavailable, p.cfg.Name, re.Response.Status)
		}
		return fmt.Errorf("oidc: provider %q token endpoint: %s, error %q", p.cfg.Name, re.Response.Status, re.ErrorCode)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%w: %q token endpoint: %w", ErrProviderUnavailable, p.cfg.Name, err)
	}
	return fmt.Errorf("oidc: provider %q token endpoint: %w", p.cfg.Name, err)
}

// recordingKeySet remembers why keys could not be fetched, because the
// verifier flattens its errors to text. It serves a single verification.
type recordingKeySet struct {
	gooidc.KeySet
	fetchErr error
}

func (k *recordingKeySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.KeySet.VerifySignature(ctx, jwt)
	// RemoteKeySet wraps fetch errors, but not a failed signature check.
	if cause := errors.Unwrap(err); cause != nil {
		k.fetchErr = cause
	}
	return payload, err
}
