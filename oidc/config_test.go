package oidc

import (
	"errors"
	"testing"
	"time"

	"github.com/tpyle/auth/v2"
)

func validProvider() Provider {
	return Provider{Name: "idp", Issuer: "https://idp.example.com", ClientID: "client", RedirectURL: testCallback}
}

func TestValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Config)
		ok   bool
	}{
		"valid":                  {func(*Config) {}, true},
		"no providers":           {func(c *Config) { c.Providers = nil }, false},
		"no name":                {func(c *Config) { c.Providers[0].Name = "" }, false},
		"no client ID":           {func(c *Config) { c.Providers[0].ClientID = "" }, false},
		"no issuer":              {func(c *Config) { c.Providers[0].Issuer = "" }, false},
		"http issuer":            {func(c *Config) { c.Providers[0].Issuer = "http://idp.example.com" }, false},
		"loopback http issuer":   {func(c *Config) { c.Providers[0].Issuer = "http://127.0.0.1:5556/dex" }, true},
		"issuer with query":      {func(c *Config) { c.Providers[0].Issuer += "?x=1" }, false},
		"issuer with user":       {func(c *Config) { c.Providers[0].Issuer = "https://a@idp.example.com" }, false},
		"unparsable issuer":      {func(c *Config) { c.Providers[0].Issuer = "https://[" }, false},
		"relative redirect":      {func(c *Config) { c.Providers[0].RedirectURL = "/callback" }, false},
		"http redirect":          {func(c *Config) { c.Providers[0].RedirectURL = "http://app.example.com/cb" }, false},
		"localhost redirect":     {func(c *Config) { c.Providers[0].RedirectURL = "http://localhost:8080/cb" }, true},
		"IPv6 loopback":          {func(c *Config) { c.Providers[0].RedirectURL = "http://[::1]:8080/cb" }, true},
		"localhost lookalike":    {func(c *Config) { c.Providers[0].RedirectURL = "http://localhost.evil.com/cb" }, false},
		"redirect with fragment": {func(c *Config) { c.Providers[0].RedirectURL += "#x" }, false},
		"custom scheme":          {func(c *Config) { c.Providers[0].RedirectURL = "myapp://callback" }, false},
		"extra parameter":        {func(c *Config) { c.Providers[0].AuthParams = map[string]string{"prompt": "login"} }, true},
		"managed parameter":      {func(c *Config) { c.Providers[0].AuthParams = map[string]string{"state": "x"} }, false},
		"duplicate name":         {func(c *Config) { c.Providers = append(c.Providers, validProvider()) }, false},
		"mixed schemes": {func(c *Config) {
			p := validProvider()
			p.Name, p.RedirectURL = "dev", "http://localhost/cb"
			c.Providers = append(c.Providers, p)
		}, false},
		"TTL too short": {func(c *Config) { c.LoginTTL = time.Second }, false},
		"TTL too long":  {func(c *Config) { c.LoginTTL = 2 * time.Hour }, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := DefaultConfig()
			c.Providers = []Provider{validProvider()}
			tc.edit(&c)
			if err := c.Validate(); (err == nil) != tc.ok {
				t.Errorf("Validate() = %v", err)
			}
		})
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New(); err == nil {
		t.Error("no options accepted")
	}
	if _, err := New(WithProvider(validProvider())); !errors.Is(err, auth.ErrNotConfigured) {
		t.Errorf("no identity store: %v", err)
	}
}

func TestDefaults(t *testing.T) {
	c, err := New(WithProvider(validProvider()), WithIdentityStore(NewMemoryIdentityStore()), WithLoginTTL(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if c.s.logins == nil || c.s.logger == nil || c.s.httpClient.Timeout == 0 || c.s.now().IsZero() || c.s.LoginTTL != 5*time.Minute {
		t.Errorf("settings = %+v", c.s)
	}
}

// Options must not modify, or later see changes to, the caller's slices.
func TestConfigIsCopied(t *testing.T) {
	backing := make([]Provider, 1, 2)
	backing[0] = validProvider()
	backing[0].Scopes = []string{"openid", "email"}
	extra := validProvider()
	extra.Name = "extra"
	c, err := New(WithConfig(Config{Providers: backing, LoginTTL: time.Minute}), WithProvider(extra), WithIdentityStore(NewMemoryIdentityStore()))
	if err != nil {
		t.Fatal(err)
	}
	if backing[:2][1].Name != "" {
		t.Error("WithProvider wrote to the caller's slice")
	}
	backing[0].Scopes[1] = "evil"
	if got := c.providers["idp"].cfg.Scopes[1]; got != "email" {
		t.Errorf("scope = %q", got)
	}
	if len(c.providers) != 2 {
		t.Errorf("%d providers", len(c.providers))
	}
}
