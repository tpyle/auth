# OpenID Connect

`github.com/tpyle/auth/oidc` lets users log in through external OpenID Connect providers such as Google, Okta, Keycloak, Auth0 or Microsoft Entra ID. A successful login issues the same access and refresh tokens as a password login, through your existing `auth.Authorizer`.

```bash
go get github.com/tpyle/auth/oidc
```

It's a **separate Go module**, so services that don't use it don't pick up its dependencies. It requires Go 1.27 or later. Discovery and ID token signatures are handled by [`coreos/go-oidc`](https://github.com/coreos/go-oidc) (Apache-2.0) and the code exchange by [`golang.org/x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2) (BSD-3-Clause).

Not supported: SAML, plain OAuth 2.0 providers without ID tokens (such as GitHub), and acting as a provider for other applications.

## Setup

Register your callback URL with the provider, then:

```go
client, err := oidc.New(
	oidc.WithProvider(oidc.Provider{
		Name:         "google", // your name for it
		Issuer:       "https://accounts.google.com",
		ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
		ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
		RedirectURL:  "https://example.com/auth/callback",
	}),
	oidc.WithIdentityStore(identities),  // implements oidc.IdentityStore
	oidc.WithLoginStore(logins),         // shared store for multi-instance deployments
	oidc.WithTokenIssuer(a),             // *auth.Authorizer
	oidc.WithClaimsProvider(claims),     // same provider as the Authorizer
	oidc.WithUserProvisioner(provision), // omit to allow only linked accounts
)
```

Repeat `WithProvider` for more providers. They can share a redirect URL. `New` doesn't contact them: each discovery document is fetched on first use, so a provider that's down doesn't stop your service from starting.

### Provider

| Field | Meaning |
|---|---|
| `Name` | Your name for the provider, passed to `BeginLogin`. Unique, and safe to change. |
| `Issuer` | The issuer URL. Must match the provider's discovery document exactly, including any trailing slash. **Changing it unlinks every identity.** |
| `ClientID`, `ClientSecret` | From the provider. Leave the secret empty for a public client. |
| `RedirectURL` | Your callback, exactly as registered. |
| `Scopes` | Default `openid email profile`. `openid` is always added. |
| `AuthParams` | Extra authorization parameters, such as `prompt`. |

URLs must use `https`, except on `localhost` and other loopback hosts. `Config` also has `LoginTTL` (default `10m`, 1m to 1h), the time a user has to log in at the provider. Both structs have `mapstructure` tags, so they load the same way as [the core config](Configuration.md#loading-configuration-with-viper).

**Microsoft Entra ID:** use your tenant's issuer, `https://login.microsoftonline.com/<tenant-id>/v2.0`. The multi-tenant `common` and `organizations` endpoints aren't supported, because their issuer doesn't match their tokens.

## Flows

### Login

```go
// GET /auth/{provider}/login
redirect, err := client.BeginLogin(r.Context(), r.PathValue("provider"))
client.SendRedirect(w, redirect) // sets a cookie, then redirects

// GET /auth/callback
res, err := client.Finish(r.Context(), client.CallbackFromRequest(w, r))
// res.Subject is the local user; res.Tokens is an *auth.TokenPair
```

### Linking (user is signed in)

```go
// POST /auth/{provider}/link, behind a.RequireAuthHandler
subject, _ := auth.SubjectFromContext(r.Context())
redirect, err := client.BeginLink(r.Context(), r.PathValue("provider"), subject)
client.SendRedirect(w, redirect)
```

The same callback finishes it. `res.Action` is `oidc.ActionLink` and `res.Tokens` is nil, since the user already has a session. The callback itself needs no authentication: the user is remembered from `BeginLink`, and the cookie proves it's the same browser.

If your frontend sends bearer tokens from JavaScript, it can't attach them to a page navigation. Set the cookie on a JSON response instead, and have the page go to the URL:

```go
http.SetCookie(w, client.Cookie(redirect))
json.NewEncoder(w).Encode(map[string]string{"url": redirect.URL})
```

Use `ListIdentities` and `Unlink` for a settings page. `Unlink` doesn't check that the user has another way to log in. Check that first.

### Sign-up

Without a `UserProvisioner`, someone whose identity isn't linked gets `ErrNotLinked`. With one, you decide who gets an account:

```go
func provision(ctx context.Context, u oidc.ExternalUser) (string, error) {
	if !u.EmailVerified || !strings.HasSuffix(u.Email, "@example.com") {
		return "", fmt.Errorf("sign-up refused: %w", auth.ErrInvalidCredentials)
	}
	return createUser(ctx, u.Name, u.Email) // returns the new user's subject
}
```

- **Never return an existing account because its email matches.** See [Security](#security).
- It may run twice for the same identity if two first logins race. Only one account gets linked. Key the account on `u.Issuer` and `u.ID` to avoid leaving an unused one behind.
- `u.Claims` has every ID token claim. Some providers put profile claims only in the UserInfo endpoint, which this package doesn't call. Configure the provider to include them in the ID token.

[`oidc/examples/server`](../oidc/examples/server) is a complete, runnable version with a built-in fake provider: `cd oidc && go run ./examples/server`, then open http://localhost:8080.

## Storage

| Interface | Purpose | Option |
|---|---|---|
| `IdentityStore` | Which provider accounts belong to which users | `WithIdentityStore` (required) |
| `LoginStore` | Logins in progress | `WithLoginStore` (default: in-memory and unbounded, for development and single instances) |

Both are called concurrently and must be safe for concurrent use.

- `CreateIdentity` fails with `ErrIdentityExists` if the issuer and external ID are already linked to **any** user. Use a unique index.
- `LookupIdentity` compares both values byte for byte. Don't use a case-insensitive collation.
- `DeleteIdentity` deletes only if the identity belongs to the given subject. Otherwise it returns `ErrIdentityNotFound`.
- `ConsumeLogin` **atomically deletes and returns** the login, so it can be finished only once.

### PostgreSQL schema

```sql
CREATE TABLE oidc_identities (
    issuer      text NOT NULL,
    external_id text NOT NULL,
    subject     text NOT NULL REFERENCES users (username) ON DELETE CASCADE,
    email       text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    PRIMARY KEY (issuer, external_id)
);
CREATE INDEX ON oidc_identities (subject);

CREATE TABLE oidc_logins (
    key        text PRIMARY KEY,
    data       bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX ON oidc_logins (expires_at);
```

```sql
-- CreateIdentity: no row affected means ErrIdentityExists
INSERT INTO oidc_identities (issuer, external_id, subject, email, created_at)
VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING;

-- ConsumeLogin: atomic, single use
DELETE FROM oidc_logins WHERE key = $1 AND expires_at > $2 RETURNING data;
```

Delete expired logins now and then, or use a store with TTLs such as Redis (`SET ... PX`, then `GETDEL`).

## Errors

| Error | Meaning | Suggested HTTP status |
|---|---|---|
| `oidc.ErrInvalidLogin` | The login is unknown, expired, already used, or from another browser | 400. Start over. |
| `oidc.ErrLoginDeclined` | The user cancelled, or the provider refused them | 403 |
| `auth.ErrInvalidCredentials` | The provider's answer failed verification | 401 |
| `oidc.ErrNotLinked` | Unknown identity, and no `UserProvisioner` | 401 or 403 |
| `oidc.ErrIdentityExists` | Linking an identity that belongs to another user | 409 |
| `oidc.ErrProviderUnavailable` | The provider is unreachable or failing | 502 |
| `oidc.ErrUnknownProvider` | No provider has that name | 404 |
| `oidc.ErrIdentityNotFound` | `Unlink`: the user has no such identity | 404 |

Errors from your `UserProvisioner` are wrapped and returned. Anything else is an internal failure or a misconfiguration, such as a wrong client secret: log it and return 500. The reason behind an `ErrInvalidCredentials` is logged at debug level through `WithLogger`.

## Security

- **A provider can't pick the local account.** Identities are looked up by issuer and `sub` in your `IdentityStore`. A provider's `sub` is never used as a local subject, even if it equals someone's username.
- **Email addresses aren't identities.** Matching accounts by email would let anyone who can get a provider to report your user's address take over their account. Have users link providers while signed in.
- **Logins are bound to the browser** by a secret cookie (`__Host-` prefixed, `HttpOnly`, `SameSite=Lax`). Without it, an attacker could start a login and trick a victim into finishing it, leaving the victim signed in as the attacker. A callback in the wrong browser can't finish or cancel the login.
- **PKCE, `state` and `nonce`** are always used, and each login can be finished once. The `iss` callback parameter (RFC 9207) is checked when present, and required if the provider advertises it.
- **ID tokens** must be signed with an asymmetric algorithm and carry the right issuer, audience, `azp`, expiry and nonce.
- **Rate-limit the login endpoint.** It needs no authentication and stores a record per call.
- **CSRF:** if you authenticate with cookies, make linking and unlinking `POST` requests and protect them, for example with `http.CrossOriginProtection`.

### Disabling users

- **Locally:** delete the user's identities, then call `RevokeAllSessions`. An identity keeps signing its user in for as long as it exists.
- **At the provider:** they can't log in again, but **existing sessions continue** until their refresh tokens expire or you revoke them. The library doesn't receive logout notifications from providers. If that matters, use a shorter `RefreshTokenTTL`. Refreshing issues a new refresh token with a full lifetime, so an active session can outlast it.
- Details of the login, such as which provider was used, aren't kept in the session. The `ClaimsProvider` gets only the subject.
