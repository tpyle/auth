package oidc

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

// cookieName names the cookie of one login. Each has its own, so logins in
// several tabs do not interfere. Over https the "__Host-" prefix makes
// browsers refuse a cookie planted by another subdomain.
func (c *Client) cookieName(state string) string {
	// Hashed because the state in a callback can be anything.
	sum := sha256.Sum256([]byte(state))
	name := "oidc-" + hex.EncodeToString(sum[:8])
	if c.secure {
		return "__Host-" + name
	}
	return name
}

func (c *Client) cookie(state, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     c.cookieName(state),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   c.secure,
		HttpOnly: true,
		// The callback is a cross-site navigation, which Strict would strip.
		SameSite: http.SameSiteLaxMode,
	}
}

// Cookie returns the cookie that ties r to the user's browser. Use it, in
// place of [Client.SendRedirect], when a script starts the login: set the
// cookie on the response, return [Redirect.URL], and have the page navigate
// there. The response must come from the same host as the redirect URL.
func (c *Client) Cookie(r *Redirect) *http.Cookie {
	return c.cookie(r.State, r.BrowserToken, int(c.s.LoginTTL.Seconds()))
}

// SendRedirect sets the login's cookie and redirects the browser to the
// provider.
func (c *Client) SendRedirect(w http.ResponseWriter, r *Redirect) {
	http.SetCookie(w, c.Cookie(r))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", r.URL)
	w.WriteHeader(http.StatusSeeOther)
}

// CallbackFromRequest reads the provider's answer and the login's cookie from
// a request to the redirect URL, and deletes the cookie, which can only be
// used once. Call it before writing the response.
func (c *Client) CallbackFromRequest(w http.ResponseWriter, r *http.Request) Callback {
	q := r.URL.Query()
	cb := Callback{
		State:  q.Get("state"),
		Code:   q.Get("code"),
		Issuer: q.Get("iss"),
		Error:  q.Get("error"),
	}
	if ck, err := r.Cookie(c.cookieName(cb.State)); err == nil {
		cb.BrowserToken = ck.Value
		http.SetCookie(w, c.cookie(cb.State, "", -1))
	}
	return cb
}
