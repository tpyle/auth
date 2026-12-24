package oidc

import (
	"context"
	"time"
)

// Identity links one account at a provider to a local user. Issuer and
// ExternalID together identify it.
type Identity struct {
	// Issuer is the provider's [Provider.Issuer].
	Issuer string
	// ExternalID is the provider's "sub" claim: an opaque, case-sensitive
	// string of up to 255 characters.
	ExternalID string
	// Subject is the local user the identity signs in. It becomes the "sub"
	// claim of issued tokens.
	Subject string
	// Email is the address the provider reported when the identity was
	// linked, if any. It is only for display, and may be out of date.
	Email string
	// CreatedAt is when the identity was linked.
	CreatedAt time.Time
}

// IdentityStore persists linked identities. Implementations must be safe for
// concurrent use.
//
// An identity signs its user in for as long as it exists, with no other check
// that the user does. Delete a user's identities when deleting or disabling
// the user.
type IdentityStore interface {
	// LookupIdentity returns the identity with exactly this issuer and
	// external ID (compare them byte for byte, not case-insensitively). It
	// must return an error wrapping [ErrIdentityNotFound] if there is none.
	LookupIdentity(ctx context.Context, issuer, externalID string) (Identity, error)
	// CreateIdentity saves a new identity. It must fail with an error
	// wrapping [ErrIdentityExists] if the issuer and external ID are already
	// linked, to any subject (use a unique index on the pair).
	CreateIdentity(ctx context.Context, id Identity) error
	// ListIdentities returns every identity linked to subject, in any order.
	// A subject with none is not an error.
	ListIdentities(ctx context.Context, subject string) ([]Identity, error)
	// DeleteIdentity removes an identity if it is linked to subject. It must
	// return an error wrapping [ErrIdentityNotFound] otherwise, so one user
	// cannot unlink another's identity.
	DeleteIdentity(ctx context.Context, subject, issuer, externalID string) error
}

// LoginStore keeps logins in progress while the user is at the provider. Keys
// are 43 characters of URL-safe base64. The data is opaque to the store and a
// few hundred bytes. It includes the login's PKCE verifier, which is useless
// without the matching authorization code. Implementations must be safe for
// concurrent use.
type LoginStore interface {
	// SaveLogin stores data under key until expiresAt.
	SaveLogin(ctx context.Context, key string, data []byte, expiresAt time.Time) error
	// ConsumeLogin atomically deletes and returns the data stored under key,
	// so that a login can be finished at most once even when two requests
	// race. It must return an error wrapping [ErrLoginNotFound] if there is
	// no such login or it expired before now. Expired logins may be deleted
	// at any time.
	ConsumeLogin(ctx context.Context, key string, now time.Time) ([]byte, error)
}
