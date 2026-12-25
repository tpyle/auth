# Agent guide

Go authentication toolkit. Five independent Go modules in one repository.

## Layout

| Path | Contents |
|---|---|
| `/` | Core module `github.com/tpyle/auth/v2`: passwords, tokens, key rotation, middleware |
| `passkey/` | Module `github.com/tpyle/auth/passkey`: WebAuthn login |
| `oidc/` | Module `github.com/tpyle/auth/oidc`: login through OpenID Connect providers |
| `authsqlite/` | Module `github.com/tpyle/auth/authsqlite`: SQLite implementation of the core stores on `database/sql` |
| `passkeysqlite/` | Module `github.com/tpyle/auth/passkeysqlite`: SQLite implementation of the `passkey` stores |
| `*/examples/`, `examples/` | Runnable examples, with tests |
| `wiki/` | User documentation, published to the GitHub wiki by CI |

In the core module: `authorizer.go` is the main API, `tokens.go` issues and parses JWTs, `keys.go` rotates signing keys, `algorithms.go` lists the signature algorithms (add new ones to `algorithmSpecs`), `http.go` is middleware and JWKS, `stores.go` defines the storage interfaces, and `memory.go` implements them in memory.

In `oidc/`: `client.go` has the flows and account resolution, `provider.go` has discovery, code exchange and ID token checks, `http.go` has the browser-binding cookie, and `internal/fakeidp` is a fake provider shared by the tests and the example.

In `authsqlite/` and `passkeysqlite/`: `schema.go` has the numbered migrations (never edit a released one, add another), and `inTx` runs transactions, whose first statement must always be a write. Library code imports no driver. Writes must be deterministic, because `github.com/tpyle/msql` replicates them as SQL text. Each has its own copy of the helpers and its own schema version table, and both can use one database.

## Conventions

- Login modules issue tokens through a small `TokenIssuer` interface that `*auth.Authorizer` implements, and keep their dependencies out of the core module.
- Modules share one shape: functional options over a plain `Config` with `mapstructure` tags, `Validate`, caller-supplied stores with in-memory implementations, sentinel errors in `errors.go`, and `WithClock` for tests.
- Failed logins return `auth.ErrInvalidCredentials` and log the reason at debug level. Store and network failures are returned as different errors.
- Never use an external identifier as a local subject. `Login` uses the username as the subject, so that could sign someone in as another user.

## Working on it

- Run commands inside each module: `go vet ./... && go test -race ./... && golangci-lint run`. `go test ./...` at the root does not cover the others.
- Every other module depends on a published core version, and `passkeysqlite` also on published `passkey` and `authsqlite` versions (the latter for tests). To develop against local changes use an uncommitted `go.work` (`go work init && go work use -r .`). CI does the same in its "local core" jobs.
- When adding a module, update both matrices in `.github/workflows/auto.yaml`, `.github/dependabot.yml`, `README.md` and `wiki/Home.md`.
- Submodule release tags are prefixed, such as `passkey/v0.1.0`.
- Wiki links use the `Page.md` form. CI rewrites them for GitHub.
- The default branch is `trunk`.
