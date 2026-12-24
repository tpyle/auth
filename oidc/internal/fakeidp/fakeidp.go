// Package fakeidp is a minimal OpenID Connect provider for tests and the
// example server. It logs everyone in as the same user without asking, so it
// must never be used for anything else.
package fakeidp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Server is the provider. Serve it at the path of Issuer. The fields must not
// be changed while it is serving, except through [Server.Update].
type Server struct {
	// Issuer is the URL the server is reachable at.
	Issuer string
	// ClientID and ClientSecret are the only accepted client's credentials.
	ClientID, ClientSecret string
	// User holds the claims of the user who is always logged in.
	User map[string]any
	// Now is the time source. Defaults to [time.Now].
	Now func() time.Time

	// The hooks below let tests misbehave.

	// EditMetadata changes the discovery document.
	EditMetadata func(map[string]any)
	// EditClaims changes the ID token's claims before signing.
	EditClaims func(map[string]any)
	// EditToken changes the token endpoint's response.
	EditToken func(map[string]any)
	// Intercept handles a request itself if it returns true.
	Intercept func(http.ResponseWriter, *http.Request) bool

	mu    sync.Mutex
	key   *rsa.PrivateKey
	kid   string
	codes map[string]url.Values
}

// New returns a server with a new signing key.
func New(issuer, clientID, clientSecret string, user map[string]any) *Server {
	s := &Server{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret, User: user,
		Now: time.Now, codes: map[string]url.Values{},
	}
	s.RotateKey()
	return s
}

// Update runs f while no request is being served.
func (s *Server) Update(f func(*Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

// RotateKey replaces the signing key and its ID.
func (s *Server) RotateKey() {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.key = key
	s.kid = rand.Text()
}

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Intercept != nil && s.Intercept(w, r) {
		return
	}
	base, err := url.Parse(s.Issuer)
	if err != nil {
		http.Error(w, "bad issuer", http.StatusInternalServerError)
		return
	}
	switch r.URL.Path {
	case base.Path + "/.well-known/openid-configuration":
		s.metadata(w)
	case base.Path + "/authorize":
		s.authorize(w, r)
	case base.Path + "/token":
		s.token(w, r)
	case base.Path + "/keys":
		writeJSON(w, http.StatusOK, map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": s.kid,
			"n": b64(s.key.N.Bytes()),
			"e": b64(big.NewInt(int64(s.key.E)).Bytes()),
		}}})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) metadata(w http.ResponseWriter) {
	m := map[string]any{
		"issuer":                                s.Issuer,
		"authorization_endpoint":                s.Issuer + "/authorize",
		"token_endpoint":                        s.Issuer + "/token",
		"jwks_uri":                              s.Issuer + "/keys",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	if s.EditMetadata != nil {
		s.EditMetadata(m)
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || q.Get("client_id") != s.ClientID || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	code := rand.Text()
	s.codes[code] = q
	back := redirect.Query()
	back.Set("code", code)
	back.Set("state", q.Get("state"))
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	id, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 section 2.3.1: the credentials are form-encoded first.
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id != s.ClientID || secret != s.ClientSecret {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostFormValue("code")
	req, ok := s.codes[code]
	delete(s.codes, code)
	challenge := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || r.PostFormValue("grant_type") != "authorization_code" ||
		r.PostFormValue("redirect_uri") != req.Get("redirect_uri") || b64(challenge[:]) != req.Get("code_challenge") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := s.Now()
	claims := map[string]any{
		"iss": s.Issuer, "aud": s.ClientID, "nonce": req.Get("nonce"),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	for k, v := range s.User {
		claims[k] = v
	}
	if s.EditClaims != nil {
		s.EditClaims(claims)
	}
	resp := map[string]any{
		"access_token": "opaque", "token_type": "Bearer", "expires_in": 300,
		"id_token": s.sign(claims),
	}
	if s.EditToken != nil {
		s.EditToken(resp)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": s.kid})
	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	input := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return input + "." + b64(sig)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
