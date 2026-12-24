// Package oidc adds login through external OpenID Connect providers, such as
// Google, Okta, Keycloak or Microsoft Entra ID, to services that use
// [github.com/tpyle/auth/v2].
//
// It implements the authorization code flow with PKCE. The browser is sent to
// the provider and comes back to a callback URL with a code, which the server
// exchanges for a signed ID token:
//
//   - [Client.BeginLogin] starts a login. [Client.BeginLink] starts adding a
//     provider account to a user who is already signed in.
//   - [Client.SendRedirect] sends the browser to the provider.
//   - [Client.Finish] handles the callback for both. For a login it issues an
//     access and refresh token pair through the
//     [github.com/tpyle/auth/v2.Authorizer], exactly as a password login does.
//
// The provider's own tokens are discarded once the user is identified.
//
// # Identities and subjects
//
// A provider identifies its users by issuer and "sub" claim. That pair is
// never used as a local subject: an [IdentityStore] maps it to one, so a
// provider cannot choose which local account it signs in to. An unknown
// identity is refused with [ErrNotLinked] unless a [UserProvisioner] creates
// an account for it. Accounts are never matched by email address.
//
// # Browser binding
//
// Every login is tied to the browser that began it by a secret cookie, so an
// attacker cannot make a victim's browser complete the attacker's login.
// [Client.SendRedirect] sets the cookie and [Client.CallbackFromRequest] reads
// it. Finish refuses callbacks without it.
//
// # State
//
// Persistence is supplied through [IdentityStore] and [LoginStore]. In-memory
// implementations are provided for tests and single-instance deployments.
package oidc
