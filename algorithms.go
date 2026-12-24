package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Algorithm is a token signature algorithm, named as in the JWT "alg" header.
type Algorithm string

// Supported signature algorithms.
//
// The ML-DSA algorithms (FIPS 204, RFC 9964) resist attacks by quantum
// computers, but their signatures are much larger than ES256's 64 bytes.
// ML-DSA-44 is the recommended one: it is the only one whose tokens fit in a
// browser cookie. Use the others only if a policy requires them.
const (
	// AlgorithmES256 is ECDSA with P-256 and SHA-256. It is the default.
	AlgorithmES256 Algorithm = "ES256"
	// AlgorithmMLDSA44 is ML-DSA-44, with 2420-byte signatures.
	AlgorithmMLDSA44 Algorithm = "ML-DSA-44"
	// AlgorithmMLDSA65 is ML-DSA-65, with 3309-byte signatures.
	AlgorithmMLDSA65 Algorithm = "ML-DSA-65"
	// AlgorithmMLDSA87 is ML-DSA-87, with 4627-byte signatures.
	AlgorithmMLDSA87 Algorithm = "ML-DSA-87"
)

// algorithmSpec is everything the package needs to know about an algorithm.
// Supporting another one means adding an entry to algorithmSpecs.
type algorithmSpec struct {
	name Algorithm
	// method signs and verifies JWTs. It must accept the keys generate
	// returns and their public halves.
	method jwt.SigningMethod
	// signatureSize is the length of a signature in bytes.
	signatureSize int
	generate      func() (crypto.Signer, error)
	// owns reports whether pub is a key for exactly this algorithm. At most
	// one algorithm may own a key, which is what ties each key to one "alg".
	owns func(pub crypto.PublicKey) bool
	// setJWK fills in the key type and the public key of j.
	setJWK func(j *JWK, pub crypto.PublicKey) error
}

var algorithmSpecs = []*algorithmSpec{
	{
		name:          AlgorithmES256,
		method:        jwt.SigningMethodES256,
		signatureSize: 64,
		generate: func() (crypto.Signer, error) {
			return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		},
		owns: func(pub crypto.PublicKey) bool {
			k, ok := pub.(*ecdsa.PublicKey)
			return ok && k != nil && k.Curve == elliptic.P256()
		},
		setJWK: setES256JWK,
	},
	mldsaSpec(AlgorithmMLDSA44, mldsa.MLDSA44()),
	mldsaSpec(AlgorithmMLDSA65, mldsa.MLDSA65()),
	mldsaSpec(AlgorithmMLDSA87, mldsa.MLDSA87()),
}

func mldsaSpec(name Algorithm, params mldsa.Parameters) *algorithmSpec {
	return &algorithmSpec{
		name:          name,
		method:        &mldsaMethod{name: name, params: params},
		signatureSize: params.SignatureSize(),
		generate: func() (crypto.Signer, error) {
			k, err := mldsa.GenerateKey(params)
			if err != nil {
				return nil, err // not k, which would be a non-nil interface
			}
			return k, nil
		},
		owns: func(pub crypto.PublicKey) bool {
			k, ok := pub.(*mldsa.PublicKey)
			return ok && k != nil && k.Parameters() == params
		},
		setJWK: func(j *JWK, pub crypto.PublicKey) error {
			j.KeyType = "AKP"
			j.PublicKey = base64.RawURLEncoding.EncodeToString(pub.(*mldsa.PublicKey).Bytes())
			return nil
		},
	}
}

func init() {
	// The JWT parser finds methods by name in golang-jwt's global registry,
	// which has no ML-DSA. Don't replace a method registered by someone else.
	for _, spec := range algorithmSpecs {
		if jwt.GetSigningMethod(string(spec.name)) == nil {
			jwt.RegisterSigningMethod(string(spec.name), func() jwt.SigningMethod { return spec.method })
		}
	}
}

// spec returns the specification of alg, or nil if it is not supported.
func (alg Algorithm) spec() *algorithmSpec {
	for _, s := range algorithmSpecs {
		if s.name == alg {
			return s
		}
	}
	return nil
}

// specForKey returns the algorithm pub belongs to, or nil if there is none.
func specForKey(pub crypto.PublicKey) *algorithmSpec {
	for _, s := range algorithmSpecs {
		if s.owns(pub) {
			return s
		}
	}
	return nil
}

// signingAlgorithm resolves the default of [Config.SigningAlgorithm].
func (c Config) signingAlgorithm() Algorithm {
	if c.SigningAlgorithm == "" {
		return AlgorithmES256
	}
	return c.SigningAlgorithm
}

// accepts reports whether tokens signed with alg may be verified.
func (c Config) accepts(alg Algorithm) bool {
	return alg.spec() != nil && (len(c.VerificationAlgorithms) == 0 || slices.Contains(c.VerificationAlgorithms, alg))
}

// acceptedMethods lists the accepted "alg" header values.
func (c Config) acceptedMethods() []string {
	var names []string
	for _, s := range algorithmSpecs {
		if c.accepts(s.name) {
			names = append(names, string(s.name))
		}
	}
	return names
}

func (c Config) validateAlgorithms() error {
	var errs []error
	if c.signingAlgorithm().spec() == nil {
		errs = append(errs, fmt.Errorf("auth: unsupported SigningAlgorithm %q", c.SigningAlgorithm))
	}
	for _, alg := range c.VerificationAlgorithms {
		if alg.spec() == nil {
			errs = append(errs, fmt.Errorf("auth: unsupported algorithm %q in VerificationAlgorithms", alg))
		}
	}
	if len(c.VerificationAlgorithms) > 0 && !slices.Contains(c.VerificationAlgorithms, c.signingAlgorithm()) {
		errs = append(errs, fmt.Errorf("auth: VerificationAlgorithms must include SigningAlgorithm %q", c.signingAlgorithm()))
	}
	return errors.Join(errs...)
}

// mldsaMethod implements [jwt.SigningMethod] as RFC 9964 specifies: pure
// ML-DSA (not HashML-DSA) with an empty context.
type mldsaMethod struct {
	name   Algorithm
	params mldsa.Parameters
}

func (m *mldsaMethod) Alg() string { return string(m.name) }

func (m *mldsaMethod) Sign(signingString string, key any) ([]byte, error) {
	k, ok := key.(*mldsa.PrivateKey)
	if !ok || k == nil {
		return nil, fmt.Errorf("%w: %s signs with a *mldsa.PrivateKey, not %T", jwt.ErrInvalidKeyType, m.name, key)
	}
	if k.PublicKey().Parameters() != m.params {
		return nil, fmt.Errorf("%w: not an %s key", jwt.ErrInvalidKey, m.name)
	}
	return k.Sign(nil, []byte(signingString), nil)
}

func (m *mldsaMethod) Verify(signingString string, sig []byte, key any) error {
	k, ok := key.(*mldsa.PublicKey)
	if !ok || k == nil {
		return fmt.Errorf("%w: %s verifies with a *mldsa.PublicKey, not %T", jwt.ErrInvalidKeyType, m.name, key)
	}
	if k.Parameters() != m.params {
		return fmt.Errorf("%w: not an %s key", jwt.ErrInvalidKey, m.name)
	}
	return mldsa.Verify(k, []byte(signingString), sig, nil)
}

// JWK is a JSON Web Key (RFC 7517) describing one verification key. Which
// fields hold the key depends on KeyType: Curve, X and Y for "EC" (ES256),
// or PublicKey for "AKP" (the ML-DSA algorithms, RFC 9964).
type JWK struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	Y         string `json:"y,omitempty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	PublicKey string `json:"pub,omitempty"`
}

// JWKSet is a JSON Web Key Set, as served from /.well-known/jwks.json.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// newJWK converts a public key to its JWK form.
func newJWK(id uuid.UUID, pub crypto.PublicKey) (JWK, error) {
	spec := specForKey(pub)
	if spec == nil {
		return JWK{}, fmt.Errorf("auth: key %s: %w", id, ErrUnsupportedKey)
	}
	j := JWK{KeyID: id.String(), Use: "sig", Algorithm: string(spec.name)}
	if err := spec.setJWK(&j, pub); err != nil {
		return JWK{}, fmt.Errorf("auth: converting key %s: %w", id, err)
	}
	return j, nil
}

func setES256JWK(j *JWK, pub crypto.PublicKey) error {
	ecdhKey, err := pub.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		return err
	}
	// Uncompressed point encoding: 0x04 || X (32 bytes) || Y (32 bytes).
	b := ecdhKey.Bytes()
	j.KeyType = "EC"
	j.Curve = "P-256"
	j.X = base64.RawURLEncoding.EncodeToString(b[1:33])
	j.Y = base64.RawURLEncoding.EncodeToString(b[33:])
	return nil
}
