package oidc

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tpyle/auth/oidc/internal/fakeidp"
	"github.com/tpyle/auth/v2"
	"golang.org/x/oauth2"
)

// handlerTransport serves requests from a handler without a network.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func TestIDTokenClaims(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(map[string]any)
		ok   bool
	}{
		"unchanged":                 {func(map[string]any) {}, true},
		"wrong nonce":               {func(m map[string]any) { m["nonce"] = "x" }, false},
		"no nonce":                  {func(m map[string]any) { delete(m, "nonce") }, false},
		"wrong issuer":              {func(m map[string]any) { m["iss"] = "https://evil.example.com" }, false},
		"wrong audience":            {func(m map[string]any) { m["aud"] = "other" }, false},
		"expired":                   {func(m map[string]any) { m["exp"] = m["iat"].(int64) - 1 }, false},
		"no sub":                    {func(m map[string]any) { delete(m, "sub") }, false},
		"azp is this client":        {func(m map[string]any) { m["azp"] = "client" }, true},
		"azp is another client":     {func(m map[string]any) { m["azp"] = "other" }, false},
		"azp is not a string":       {func(m map[string]any) { m["azp"] = []string{"client"} }, false},
		"several audiences, azp":    {func(m map[string]any) { m["aud"] = []string{"client", "api"}; m["azp"] = "client" }, true},
		"several audiences, no azp": {func(m map[string]any) { m["aud"] = []string{"client", "api"} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.linkIdentity("alice")
			e.idp.Update(func(s *fakeidp.Server) { s.EditClaims = tc.edit })
			_, err := e.finish(e.visit(e.beginLogin()))
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestEmailVerified(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  bool
	}{{true, true}, {"true", true}, {false, false}, {"false", false}, {nil, false}, {1, false}} {
		e := newEnv(t)
		e.linkIdentity("alice")
		e.idp.Update(func(s *fakeidp.Server) {
			s.EditClaims = func(m map[string]any) { m["email_verified"] = tc.value }
		})
		res, err := e.finish(e.visit(e.beginLogin()))
		if err != nil || res.User.EmailVerified != tc.want {
			t.Errorf("email_verified %v (%T): %+v, %v", tc.value, tc.value, res, err)
		}
	}
}

func TestIDTokenSignature(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	withHeader := func(header, sig string) func(map[string]any) {
		return func(m map[string]any) {
			payload := strings.Split(m["id_token"].(string), ".")[1]
			m["id_token"] = enc([]byte(header)) + "." + payload + "." + sig
		}
	}
	for name, edit := range map[string]func(map[string]any){
		"alg none":  withHeader(`{"alg":"none"}`, ""),
		"alg HS256": withHeader(`{"alg":"HS256"}`, enc(make([]byte, 32))),
		"bad sig":   withHeader(`{"alg":"RS256"}`, enc(make([]byte, 256))),
		"garbage":   func(m map[string]any) { m["id_token"] = "garbage" },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.linkIdentity("alice")
			e.idp.Update(func(s *fakeidp.Server) {
				s.EditToken = edit
				s.EditMetadata = func(m map[string]any) {
					m["id_token_signing_alg_values_supported"] = []string{"none", "HS256", "RS256"}
				}
			})
			if _, err := e.finish(e.visit(e.beginLogin())); !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestKeyRotation(t *testing.T) {
	e := newEnv(t)
	e.linkIdentity("alice")
	for range 2 {
		if _, err := e.finish(e.visit(e.beginLogin())); err != nil {
			t.Fatal(err)
		}
		e.idp.RotateKey()
	}
}

// failPath makes the provider answer requests ending in suffix with status
// and body.
func (e *env) failPath(suffix string, status int, body string) {
	e.idp.Update(func(s *fakeidp.Server) {
		s.Intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, suffix) {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		}
	})
}

func TestTokenEndpointFailures(t *testing.T) {
	const secret = "sensitive-detail"
	for name, tc := range map[string]struct {
		path   string
		status int
		body   string
		want   error // nil means an internal error
	}{
		"bad code":         {"/token", 400, `{"error":"invalid_grant","error_description":"` + secret + `"}`, auth.ErrInvalidCredentials},
		"bad client":       {"/token", 401, `{"error":"invalid_client","error_description":"` + secret + `"}`, nil},
		"rate limited":     {"/token", 429, secret, ErrProviderUnavailable},
		"down":             {"/token", 503, secret, ErrProviderUnavailable},
		"malformed":        {"/token", 200, `{`, nil},
		"no ID token":      {"/token", 200, `{"access_token":"x"}`, nil},
		"keys unavailable": {"/keys", 503, "", ErrProviderUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.linkIdentity("alice")
			cb := e.visit(e.beginLogin())
			e.failPath(tc.path, tc.status, tc.body)
			_, err := e.finish(cb)
			if err == nil {
				t.Fatal("no error")
			}
			for _, sentinel := range []error{auth.ErrInvalidCredentials, ErrProviderUnavailable} {
				if errors.Is(err, sentinel) != (sentinel == tc.want) {
					t.Errorf("err = %v, want %v", err, tc.want)
				}
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error includes the response body: %v", err)
			}
		})
	}
}

func TestNetworkFailureAndCancellation(t *testing.T) {
	e := newEnv(t)
	cb := e.visit(e.beginLogin())
	e.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errBoom })
	if _, err := e.finish(cb); !errors.Is(err, ErrProviderUnavailable) || !errors.Is(err, errBoom) {
		t.Errorf("network failure: %v", err)
	}

	e = newEnv(t)
	cb = e.visit(e.beginLogin())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.c.Finish(ctx, cb); !errors.Is(err, context.Canceled) || errors.Is(err, ErrProviderUnavailable) {
		t.Errorf("cancelled: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientAuthentication(t *testing.T) {
	for name, tc := range map[string]struct {
		secret  string
		methods []string
		basic   bool
	}{
		"default":       {"s&/+", nil, true},
		"basic":         {"s&/+", []string{"client_secret_post", "client_secret_basic"}, true},
		"post":          {"s&/+", []string{"client_secret_post"}, false},
		"unknown":       {"s&/+", []string{"private_key_jwt"}, true},
		"public client": {"", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			var basic atomic.Bool
			e := newEnv(t)
			e.linkIdentity("alice")
			e.idp.Update(func(s *fakeidp.Server) {
				s.ClientSecret = tc.secret
				s.EditMetadata = func(m map[string]any) {
					if tc.methods != nil {
						m["token_endpoint_auth_methods_supported"] = tc.methods
					}
				}
				s.Intercept = func(_ http.ResponseWriter, r *http.Request) bool {
					if strings.HasSuffix(r.URL.Path, "/token") {
						_, _, ok := r.BasicAuth()
						basic.Store(ok)
					}
					return false
				}
			})
			p := e.provider()
			p.ClientSecret = tc.secret
			e.c = e.newClient(WithConfig(Config{Providers: []Provider{p}, LoginTTL: time.Minute}))
			if _, err := e.finish(e.visit(e.beginLogin())); err != nil {
				t.Fatal(err)
			}
			if basic.Load() != tc.basic {
				t.Errorf("basic auth = %v, want %v", basic.Load(), tc.basic)
			}
		})
	}
}

func TestDiscoveryFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		key         string
		value       any
		unavailable bool
	}{
		"issuer mismatch":     {"issuer", "https://evil.example.com", false},
		"plain http token":    {"token_endpoint", "http://idp.example.com/token", false},
		"no keys":             {"jwks_uri", "", false},
		"no authorize":        {"authorization_endpoint", nil, false},
		"wrong metadata type": {"token_endpoint_auth_methods_supported", "client_secret_basic", false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.idp.Update(func(s *fakeidp.Server) {
				s.EditMetadata = func(m map[string]any) { m[tc.key] = tc.value }
			})
			_, err := e.c.BeginLogin(t.Context(), "idp")
			if err == nil || errors.Is(err, ErrProviderUnavailable) != tc.unavailable {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// A failed discovery is retried, a successful one is not repeated, and
// concurrent first uses share one request.
func TestDiscoveryCaching(t *testing.T) {
	e := newEnv(t)
	e.failPath("/openid-configuration", 503, "")
	if _, err := e.c.BeginLogin(t.Context(), "idp"); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("err = %v", err)
	}
	var fetches atomic.Int64
	e.idp.Update(func(s *fakeidp.Server) {
		s.Intercept = func(http.ResponseWriter, *http.Request) bool { fetches.Add(1); return false }
	})
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := e.c.BeginLogin(t.Context(), "idp"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if fetches.Load() != 1 {
		t.Errorf("%d discovery requests", fetches.Load())
	}
}

func TestDiscoveryCancelled(t *testing.T) {
	e := newEnv(t)
	started, release := make(chan struct{}), make(chan struct{})
	e.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(started)
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-release:
			return nil, errBoom
		}
	})
	first, cancelFirst := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		_, err := e.c.BeginLogin(first, "idp")
		done <- err
	}()
	<-started
	// A second caller waiting for the first can give up on its own.
	second, cancelSecond := context.WithCancel(t.Context())
	cancelSecond()
	if _, err := e.c.BeginLogin(second, "idp"); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting: %v", err)
	}
	cancelFirst()
	if err := <-done; !errors.Is(err, context.Canceled) || errors.Is(err, ErrProviderUnavailable) {
		t.Errorf("fetching: %v", err)
	}
	close(release)
}

func TestAuthStyleNeverProbes(t *testing.T) {
	for _, secret := range []string{"", "s"} {
		for _, methods := range [][]string{nil, {"none"}, {"client_secret_post"}} {
			if authStyle(secret, methods) == oauth2.AuthStyleAutoDetect {
				t.Errorf("authStyle(%q, %v) probes", secret, methods)
			}
		}
	}
}
