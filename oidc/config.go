package oidc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/tpyle/auth/v2"
)

// Provider describes an OpenID Connect provider and this application's
// registration with it.
type Provider struct {
	// Name identifies the provider to [Client.BeginLogin], for example
	// "google". It must be unique, and is not stored with identities, so it
	// can be changed later. Required.
	Name string `mapstructure:"name"`
	// Issuer is the provider's issuer URL, such as
	// "https://accounts.google.com". It must match the "issuer" in the
	// provider's discovery document exactly, including any trailing slash.
	// Linked identities are stored under it, so changing it unlinks them.
	// It must use https, except on a loopback host. Required.
	Issuer string `mapstructure:"issuer"`
	// ClientID is the ID the provider assigned to this application. Some
	// providers (such as Microsoft Entra ID) give the same user a different
	// "sub" for each client ID, so changing it can also unlink identities.
	// Required.
	ClientID string `mapstructure:"client_id"`
	// ClientSecret is the secret the provider assigned to this application.
	// Leave it empty for a public client, which relies on PKCE alone.
	ClientSecret string `mapstructure:"client_secret"`
	// RedirectURL is the application's callback URL, exactly as registered
	// with the provider. It must use https, except on a loopback host.
	// Required.
	RedirectURL string `mapstructure:"redirect_url"`
	// Scopes are the scopes to request. Defaults to "openid", "email" and
	// "profile". "openid" is always included.
	Scopes []string `mapstructure:"scopes"`
	// AuthParams are extra query parameters for the authorization request,
	// such as "prompt" or "login_hint". Parameters that this package manages
	// are rejected. Parameters that ask the provider to restrict who can log
	// in (such as Google's "hd") are only hints, because the user can remove
	// them: also check the matching claim in the [UserProvisioner].
	AuthParams map[string]string `mapstructure:"auth_params"`
}

// managedParams are authorization request parameters that callers may not set,
// because the flow's security or the callback format depends on them.
var managedParams = []string{
	"client_id", "client_secret", "redirect_uri", "response_type", "response_mode", "scope", "state",
	"nonce", "code_challenge", "code_challenge_method", "request", "request_uri",
}

func (p Provider) validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("oidc: provider %q: "+format, append([]any{p.Name}, args...)...))
	}
	if p.Name == "" {
		fail("Name is required")
	}
	if p.ClientID == "" {
		fail("ClientID is required")
	}
	if u, err := checkURL(p.Issuer); err != nil {
		fail("Issuer %w", err)
	} else if u.RawQuery != "" {
		fail("Issuer must not have a query")
	}
	if _, err := checkURL(p.RedirectURL); err != nil {
		fail("RedirectURL %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(p.AuthParams)) {
		if slices.Contains(managedParams, name) {
			fail("AuthParams must not set %q", name)
		}
	}
	return errors.Join(errs...)
}

// checkURL requires an absolute https URL, or http on a loopback host,
// without credentials or a fragment.
func checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%q must be an absolute https URL", raw)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("%q must use https (http is allowed only on a loopback host)", raw)
	}
	return u, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

// Config holds the plain-data settings of a [Client]. Start from
// [DefaultConfig], add providers, and pass it to [New] with [WithConfig].
type Config struct {
	// Providers are the providers users can log in with. At least one is
	// required. Their redirect URLs must all use the same scheme.
	Providers []Provider `mapstructure:"providers"`
	// LoginTTL is how long the user has to log in at the provider and come
	// back. Must be between 1m and 1h.
	LoginTTL time.Duration `mapstructure:"login_ttl"`
}

// Limits on [Config.LoginTTL].
const (
	minLoginTTL = time.Minute
	maxLoginTTL = time.Hour
)

// DefaultConfig returns the defaults. Providers is empty and must be set.
func DefaultConfig() Config {
	return Config{LoginTTL: 10 * time.Minute}
}

// Validate reports whether c can be used. It does not contact the providers.
func (c Config) Validate() error {
	var errs []error
	if len(c.Providers) == 0 {
		errs = append(errs, errors.New("oidc: at least one Provider is required"))
	}
	names := map[string]bool{}
	schemes := map[string]bool{}
	for _, p := range c.Providers {
		if err := p.validate(); err != nil {
			errs = append(errs, err)
		} else {
			u, _ := url.Parse(p.RedirectURL) // validated above
			schemes[u.Scheme] = true
		}
		if names[p.Name] {
			errs = append(errs, fmt.Errorf("oidc: duplicate provider name %q", p.Name))
		}
		names[p.Name] = true
	}
	if len(schemes) > 1 {
		errs = append(errs, errors.New("oidc: redirect URLs must be all https or all http"))
	}
	if c.LoginTTL < minLoginTTL || c.LoginTTL > maxLoginTTL {
		errs = append(errs, fmt.Errorf("oidc: LoginTTL must be between %v and %v", minLoginTTL, maxLoginTTL))
	}
	return errors.Join(errs...)
}

// TokenIssuer issues tokens after a successful login. [*auth.Authorizer]
// implements it.
type TokenIssuer interface {
	IssueTokenPair(ctx context.Context, subject string, extra map[string]any) (*auth.TokenPair, error)
}

// UserProvisioner creates a local account for someone who logged in with an
// identity that is not linked to one, and returns the new account's subject.
// The identity is then linked to it.
//
// Do not return an existing account because its username or email address
// matches: anyone who can get a provider to report that address could then
// take the account over. Let the account's owner link the identity while
// signed in instead (see [Client.BeginLink]).
//
// To refuse someone, for example because of their email domain, return an
// error, such as one wrapping [auth.ErrInvalidCredentials]. [Client.Finish]
// wraps and returns it.
//
// It may be called more than once for the same identity: when two first logins
// race, or when linking fails after the account was created. Make it
// idempotent by keying the new account on u.Issuer and u.ID, or accept that
// an unused account may be left behind.
type UserProvisioner func(ctx context.Context, u ExternalUser) (subject string, err error)

// settings is the full internal configuration assembled from options.
type settings struct {
	Config
	identities     IdentityStore
	logins         LoginStore
	issuer         TokenIssuer
	provisioner    UserProvisioner
	claimsProvider auth.ClaimsProvider
	httpClient     *http.Client
	logger         *slog.Logger
	now            func() time.Time
}

// Option configures a [Client].
type Option func(*settings)

// WithConfig replaces all plain-data settings with cfg. Options applied after
// it override or add to them.
func WithConfig(cfg Config) Option {
	return func(s *settings) { s.Config = cfg }
}

// WithProvider adds p to [Config.Providers].
func WithProvider(p Provider) Option {
	return func(s *settings) { s.Providers = append(slices.Clone(s.Providers), p) }
}

// WithLoginTTL sets [Config.LoginTTL].
func WithLoginTTL(d time.Duration) Option {
	return func(s *settings) { s.LoginTTL = d }
}

// WithIdentityStore sets where linked identities are kept. Required.
func WithIdentityStore(store IdentityStore) Option {
	return func(s *settings) { s.identities = store }
}

// WithLoginStore sets where logins in progress are kept. Without it, a
// private, unbounded [MemoryLoginStore] is used, so a login must finish on the
// instance that began it. Use a shared store with expiry (a database table or
// Redis) when running several instances.
func WithLoginStore(store LoginStore) Option {
	return func(s *settings) { s.logins = store }
}

// WithTokenIssuer sets what [Client.Finish] issues tokens with, normally the
// application's [*auth.Authorizer]. Without it, [Result.Tokens] is always nil
// and the caller must create the session.
func WithTokenIssuer(issuer TokenIssuer) Option {
	return func(s *settings) { s.issuer = issuer }
}

// WithUserProvisioner lets people without an account sign up by logging in.
// Without it, their logins fail with [ErrNotLinked].
func WithUserProvisioner(p UserProvisioner) Option {
	return func(s *settings) { s.provisioner = p }
}

// WithClaimsProvider sets the source of extra access-token claims. Pass the
// same provider given to the [auth.Authorizer], which supplies the claims
// again on every refresh, so that they do not change on the first one.
func WithClaimsProvider(p auth.ClaimsProvider) Option {
	return func(s *settings) { s.claimsProvider = p }
}

// WithHTTPClient sets the client used for requests to providers. Defaults to
// one with a 10 second timeout.
func WithHTTPClient(c *http.Client) Option {
	return func(s *settings) { s.httpClient = c }
}

// WithLogger sets the logger used for the reasons logins fail, at debug
// level. Defaults to [slog.Default].
func WithLogger(l *slog.Logger) Option {
	return func(s *settings) { s.logger = l }
}

// WithClock overrides the time source. Intended for tests.
func WithClock(now func() time.Time) Option {
	return func(s *settings) { s.now = now }
}

func buildSettings(opts []Option) (*settings, error) {
	s := &settings{Config: DefaultConfig()}
	for _, opt := range opts {
		opt(s)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.identities == nil {
		return nil, fmt.Errorf("%w: no IdentityStore", auth.ErrNotConfigured)
	}
	if s.logins == nil {
		s.logins = NewMemoryLoginStore()
	}
	if s.httpClient == nil {
		s.httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	if s.logger == nil {
		s.logger = slog.Default()
	}
	clock := s.now
	if clock == nil {
		clock = time.Now
	}
	// Wall time only, as in the core package: stored timestamps are compared
	// across instances.
	s.now = func() time.Time { return clock().Round(0) }
	return s, nil
}
