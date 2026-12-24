package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBrowserRoundTrip(t *testing.T) {
	e := newEnv(t)
	e.linkIdentity("alice")
	rd := e.beginLogin()
	rec := httptest.NewRecorder()
	e.c.SendRedirect(rec, rd)
	resp := rec.Result()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != rd.URL || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("redirect = %d %v", resp.StatusCode, resp.Header)
	}
	ck := resp.Cookies()[0]
	if !strings.HasPrefix(ck.Name, "__Host-oidc-") || !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" ||
		ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 600 {
		t.Errorf("cookie = %+v", ck)
	}

	at := e.visit(rd)
	q := url.Values{"state": {at.State}, "code": {at.Code}, "iss": {e.idp.Issuer}}
	req := httptest.NewRequest(http.MethodGet, testCallback+"?"+q.Encode(), nil)
	req.AddCookie(ck)
	rec = httptest.NewRecorder()
	cb := e.c.CallbackFromRequest(rec, req)
	if cleared := rec.Result().Cookies(); len(cleared) != 1 || cleared[0].Name != ck.Name || cleared[0].MaxAge >= 0 || !cleared[0].Secure {
		t.Errorf("cleared = %+v", cleared)
	}
	if res, err := e.finish(cb); err != nil || res.Subject != "alice" {
		t.Errorf("Finish = %+v, %v", res, err)
	}
}

func TestCallbackFromRequest(t *testing.T) {
	e := newEnv(t)
	rd := e.beginLogin()
	name := e.c.Cookie(rd).Name
	for label, tc := range map[string]struct {
		cookie string
		want   string
	}{
		"right cookie":        {name, "v"},
		"no cookie":           {"", ""},
		"another login's":     {e.c.Cookie(e.beginLogin()).Name, ""},
		"without host prefix": {strings.TrimPrefix(name, "__Host-"), ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/cb?error=access_denied&state="+rd.State, nil)
		if tc.cookie != "" {
			req.AddCookie(&http.Cookie{Name: tc.cookie, Value: "v"})
		}
		rec := httptest.NewRecorder()
		cb := e.c.CallbackFromRequest(rec, req)
		if cb.BrowserToken != tc.want || cb.Error != "access_denied" || cb.State != rd.State {
			t.Errorf("%s: %+v", label, cb)
		}
		if cleared := len(rec.Result().Cookies()) > 0; cleared != (tc.want != "") {
			t.Errorf("%s: cleared = %v", label, cleared)
		}
	}
}

func TestCookieOverHTTP(t *testing.T) {
	p := validProvider()
	p.RedirectURL = "http://localhost:8080/callback"
	c, err := New(WithProvider(p), WithIdentityStore(NewMemoryIdentityStore()))
	if err != nil {
		t.Fatal(err)
	}
	if ck := c.Cookie(&Redirect{State: "s"}); ck.Secure || !strings.HasPrefix(ck.Name, "oidc-") {
		t.Errorf("cookie = %+v", ck)
	}
}
