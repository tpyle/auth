package main

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tpyle/auth/v2"
)

// Drives the whole app as a browser would, following redirects through the
// fake provider with a cookie jar.
func TestServer(t *testing.T) {
	a, err := auth.New(t.Context(), auth.WithAuthCookie(sessionCookie))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()

	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer srv.Close()
	provider, idp := fakeProvider(srv.URL)
	provider.RedirectURL = srv.URL + "/auth/callback"
	client, err := newClient(a, provider)
	if err != nil {
		t.Fatal(err)
	}
	handler = newHandler(a, client, idp)

	newBrowser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar}
	}
	read := func(resp *http.Response, err error) (int, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	signedInAs := regexp.MustCompile(`<b>(user-\w+)</b>`)
	subject := func(body string) string {
		if m := signedInAs.FindStringSubmatch(body); m != nil {
			return m[1]
		}
		return ""
	}

	b := newBrowser()
	if _, body := read(b.Get(srv.URL)); subject(body) != "" {
		t.Errorf("signed in before login: %s", body)
	}
	_, body := read(b.PostForm(srv.URL+"/auth/login", nil))
	first := subject(body)
	if first == "" || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("after login: %s", body)
	}
	if _, body = read(b.PostForm(srv.URL+"/auth/link", nil)); subject(body) != first {
		t.Errorf("after linking again: %s", body)
	}
	if _, body = read(newBrowser().PostForm(srv.URL+"/auth/login", nil)); subject(body) != first {
		t.Errorf("second browser: %s", body)
	}
	form := url.Values{"issuer": {provider.Issuer}, "id": {"1234"}}
	if _, body = read(b.PostForm(srv.URL+"/auth/unlink", form)); strings.Contains(body, "alice@example.com") {
		t.Errorf("after unlinking: %s", body)
	}
	if status, _ := read(b.PostForm(srv.URL+"/auth/unlink", form)); status != http.StatusNotFound {
		t.Errorf("unlinking twice = %d", status)
	}
	// Someone new signs up with the identity, so the first user cannot have
	// it back.
	_, body = read(newBrowser().PostForm(srv.URL+"/auth/login", nil))
	if s := subject(body); s == "" || s == first {
		t.Errorf("new user is %q", s)
	}
	if status, _ := read(b.PostForm(srv.URL+"/auth/link", nil)); status != http.StatusConflict {
		t.Errorf("linking another user's identity = %d", status)
	}
	if _, body = read(b.PostForm(srv.URL+"/logout", nil)); subject(body) != "" {
		t.Errorf("after logout: %s", body)
	}

	for path, want := range map[string]int{
		"/auth/callback":                             http.StatusBadRequest,
		"/auth/callback?state=x&code=y":              http.StatusBadRequest,
		"/auth/callback?state=x&error=access_denied": http.StatusBadRequest,
	} {
		if status, _ := read(b.Get(srv.URL + path)); status != want {
			t.Errorf("GET %s = %d, want %d", path, status, want)
		}
	}
	if status, _ := read(b.PostForm(srv.URL+"/auth/link", nil)); status != http.StatusUnauthorized {
		t.Errorf("linking while signed out = %d", status)
	}
}
