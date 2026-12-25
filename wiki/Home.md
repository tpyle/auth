# auth v2

`github.com/tpyle/auth/v2` is a password and token authentication toolkit for Go services. It handles password hashing, JWT issuance and verification, refresh-token rotation, and signing-key rotation, and leaves persistence to you through three small interfaces.

```go
import "github.com/tpyle/auth/v2"
```

## Features

- **Argon2id password hashing** in the standard PHC string format (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`). Cost parameters live inside each hash, so changing them never locks anyone out. Outdated hashes are upgraded automatically on login. Stored hashes with absurd parameters are rejected before any work is done, so a corrupt hash cannot exhaust memory or CPU.
- **Login timing equalization.** Unknown users are checked against a dummy hash, so they take about as long to reject as a wrong password.
- **Bounded hashing memory.** A semaphore caps concurrent Argon2 computations.
- **Signed JWTs** for access tokens and refresh tokens, using ES256 (P-256 ECDSA) by default or [post-quantum ML-DSA](Tokens-and-Keys.md#signing-algorithms). Each kind is rejected where the other is expected.
- **Refresh-token rotation with reuse detection.** Each refresh token is exchanged once. Presenting a spent token revokes the whole session ("family"). A short grace window (default 30s) tolerates concurrent refreshes from several tabs and retries.
- **Revoke all sessions** for a user, e.g. after a password change.
- **Automatic signing-key rotation.** Private keys stay in process memory. Only public keys are persisted, so several instances can verify each other's tokens through a shared `KeyStore`. Each key is published one rotation interval before it starts signing, and verification keys are cached in memory, with reloads rate-limited.
- **Optional `iss`/`aud` claims** with enforcement on verification.
- **net/http middleware** for optional and required authentication, using a `Bearer` header or a cookie.
- **JWKS endpoint** so other services can verify tokens with any standard JWT library.
- **In-memory stores** for tests, examples and single-instance deployments.
- **SQLite stores** on plain `database/sql` through the separate [`github.com/tpyle/auth/authsqlite`](Storage.md#sqlite) module, and [`passkeysqlite`](Passkeys.md#sqlite) for passkeys.
- **Passkeys (FIDO2/WebAuthn)** through the separate [`github.com/tpyle/auth/passkey`](Passkeys.md) module, which issues the same tokens as a password login.
- **OpenID Connect login** (Google, Okta, Keycloak, Entra ID, ...) through the separate [`github.com/tpyle/auth/oidc`](OpenID-Connect.md) module.
- Requires Go 1.27 or later. Dependencies: `golang-jwt/jwt/v5`, `google/uuid`, `golang.org/x/crypto`. No dependency on any configuration library.

## Pages

| Page | Contents |
|---|---|
| [Getting Started](Getting-Started.md) | Install, create an `Authorizer`, hash passwords, log in, verify, refresh, log out |
| [Configuration](Configuration.md) | Every `Config` field and option, defaults, loading config with Viper |
| [Storage](Storage.md) | The store interfaces, the SQLite module, PostgreSQL schemas, in-memory stores |
| [Tokens and Keys](Tokens-and-Keys.md) | Token layout, refresh rotation, reuse detection, key rotation, JWKS |
| [HTTP Middleware](HTTP-Middleware.md) | `AuthHandler`, `RequireAuthHandler`, token extraction, a full server example |
| [Error Handling](Error-Handling.md) | Every sentinel error and how to map it to HTTP statuses |
| [Security](Security.md) | Hashing parameters, cryptographic choices, deployment advice |
| [Passkeys](Passkeys.md) | Passwordless login with passkeys and FIDO2 security keys (the `passkey` module) |
| [OpenID Connect](OpenID-Connect.md) | Login through external providers (the `oidc` module) |
| [Migrating from v1](Migrating-from-v1.md) | API mapping and behavior changes from v1 |
