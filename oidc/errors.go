package oidc

import "errors"

// Errors returned by the package. They may be wrapped, so compare them with
// [errors.Is]. Callbacks that fail verification return
// [auth.ErrInvalidCredentials] from the core package.
var (
	// ErrUnknownProvider means no configured [Provider] has the given name.
	ErrUnknownProvider = errors.New("oidc: unknown provider")

	// ErrInvalidLogin means the callback does not match a login in progress:
	// its state is unknown, expired or already used, it came from another
	// browser, or its cookie or code is missing. The user should start over.
	ErrInvalidLogin = errors.New("oidc: invalid or expired login")

	// ErrLoginDeclined means the provider reported that the user cancelled,
	// or was not allowed to complete, the login.
	ErrLoginDeclined = errors.New("oidc: login declined at the provider")

	// ErrProviderUnavailable means the provider could not be reached or
	// reported a temporary failure. The user may try again later.
	ErrProviderUnavailable = errors.New("oidc: provider unavailable")

	// ErrNotLinked means the provider verified the user, but the identity is
	// not linked to a local account and no [UserProvisioner] is configured.
	ErrNotLinked = errors.New("oidc: identity is not linked to an account")

	// ErrIdentityExists must be returned (optionally wrapped) by
	// [IdentityStore.CreateIdentity] when the identity is already linked, to
	// any subject. [Client.Finish] returns it when a user tries to link an
	// identity that belongs to a different account.
	ErrIdentityExists = errors.New("oidc: identity already linked")

	// ErrIdentityNotFound must be returned (optionally wrapped) by
	// [IdentityStore.LookupIdentity] and [IdentityStore.DeleteIdentity] when
	// there is no such identity.
	ErrIdentityNotFound = errors.New("oidc: identity not found")

	// ErrLoginNotFound must be returned (optionally wrapped) by
	// [LoginStore.ConsumeLogin] when no unexpired login has the given key.
	// Callers of this package see [ErrInvalidLogin] instead.
	ErrLoginNotFound = errors.New("oidc: login not found")
)
