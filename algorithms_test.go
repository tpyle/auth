package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var allAlgorithms = []Algorithm{AlgorithmES256, AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87}

func forEachAlgorithm(t *testing.T, f func(t *testing.T, alg Algorithm)) {
	for _, alg := range allAlgorithms {
		t.Run(string(alg), func(t *testing.T) { f(t, alg) })
	}
}

func newSigner(t *testing.T, alg Algorithm) crypto.Signer {
	t.Helper()
	k, err := alg.spec().generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestRFC9964Vectors checks interoperability with the examples in appendix
// A.1 of RFC 9964.
func TestRFC9964Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Alg      Algorithm
		Pub, JWS string
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 3 {
		t.Fatalf("got %d vectors; want 3", len(vectors))
	}
	for _, v := range vectors {
		t.Run(string(v.Alg), func(t *testing.T) {
			spec := v.Alg.spec()
			// Every example uses the all-zeros seed.
			priv, err := mldsa.NewPrivateKey(spec.method.(*mldsaMethod).params, make([]byte, mldsa.PrivateKeySize))
			if err != nil {
				t.Fatal(err)
			}
			jwk, err := newJWK(uuid.New(), priv.Public())
			if err != nil {
				t.Fatal(err)
			}
			if jwk.KeyType != "AKP" || jwk.Algorithm != string(v.Alg) || jwk.PublicKey != v.Pub {
				t.Errorf("JWK differs from the RFC: kty %q, alg %q", jwk.KeyType, jwk.Algorithm)
			}
			i := strings.LastIndexByte(v.JWS, '.')
			sig, err := base64.RawURLEncoding.DecodeString(v.JWS[i+1:])
			if err != nil {
				t.Fatal(err)
			}
			if err := spec.method.Verify(v.JWS[:i], sig, priv.Public()); err != nil {
				t.Errorf("RFC signature rejected: %v", err)
			}
			if err := spec.method.Verify(v.JWS[:i]+"x", sig, priv.Public()); err == nil {
				t.Error("signature accepted for a different message")
			}
		})
	}
}

func TestAlgorithmsEndToEnd(t *testing.T) {
	forEachAlgorithm(t, func(t *testing.T, alg Algorithm) {
		ctx := context.Background()
		clock := newFakeClock()
		keys := NewMemoryKeyStore()
		opts := []Option{WithClock(clock.Now), WithKeyStore(keys), WithSigningAlgorithm(alg)}
		a := newTestAuthorizer(t, append(opts, WithRefreshTokenStore(NewMemoryRefreshTokenStore()))...)
		other := newTestAuthorizer(t, opts...)

		pair, err := a.IssueTokenPair(ctx, "bob", map[string]any{"role": "admin"})
		if err != nil {
			t.Fatal(err)
		}
		hdr, _, _ := strings.Cut(pair.AccessToken, ".")
		if h := decodeSegment(t, hdr); !strings.Contains(h, `"alg":"`+string(alg)+`"`) {
			t.Errorf("header = %s", h)
		}
		for name, v := range map[string]*Authorizer{"issuer": a, "other instance": other} {
			if c, err := v.VerifyAccessToken(ctx, pair.AccessToken); err != nil || c.Subject != "bob" {
				t.Errorf("%s: claims = %v, err = %v", name, c, err)
			}
		}
		if err := a.keys.rotate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Refresh(ctx, pair.RefreshToken); err != nil {
			t.Errorf("refresh after rotation: %v", err)
		}
		if got := a.keys.current.Load().alg.name; got != alg {
			t.Errorf("rotated to a key for %s", got)
		}
		clock.Advance(time.Hour)
		if _, err := a.VerifyAccessToken(ctx, pair.AccessToken); !errors.Is(err, ErrTokenExpired) {
			t.Errorf("err = %v; want ErrTokenExpired", err)
		}
	})
}

// Changing the signing algorithm must not log anyone out.
func TestAlgorithmMigration(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	keys, refresh := NewMemoryKeyStore(), NewMemoryRefreshTokenStore()
	opts := []Option{WithClock(clock.Now), WithKeyStore(keys), WithRefreshTokenStore(refresh)}
	old := newTestAuthorizer(t, opts...)
	pair, err := old.IssueTokenPair(ctx, "bob", nil)
	if err != nil {
		t.Fatal(err)
	}

	migrated := newTestAuthorizer(t, append(opts, WithSigningAlgorithm(AlgorithmMLDSA44))...)
	if _, err := migrated.VerifyAccessToken(ctx, pair.AccessToken); err != nil {
		t.Errorf("old token rejected after migration: %v", err)
	}
	next, err := migrated.Refresh(ctx, pair.RefreshToken)
	if err != nil {
		t.Fatalf("old refresh token rejected after migration: %v", err)
	}
	// An instance not yet switched over accepts the new tokens.
	clock.Advance(keyRefreshMinInterval) // reloads of the key set are rate-limited
	if _, err := old.VerifyAccessToken(ctx, next.AccessToken); err != nil {
		t.Errorf("new token rejected by an instance still using ES256: %v", err)
	}
	set, err := migrated.JWKS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, k := range set.Keys {
		count[k.Algorithm]++
	}
	if count["ES256"] != 2 || count["ML-DSA-44"] != 2 {
		t.Errorf("JWKS algorithms = %v", count)
	}

	// Retiring ES256 rejects its tokens and stops publishing its keys.
	retired := newTestAuthorizer(t, append(opts,
		WithSigningAlgorithm(AlgorithmMLDSA44), WithVerificationAlgorithms(AlgorithmMLDSA44))...)
	if _, err := retired.VerifyAccessToken(ctx, pair.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("ES256 token: err = %v; want ErrInvalidToken", err)
	}
	if _, err := retired.VerifyAccessToken(ctx, next.AccessToken); err != nil {
		t.Errorf("ML-DSA-44 token: %v", err)
	}
	if set, err = retired.JWKS(ctx); err != nil {
		t.Fatal(err)
	}
	for _, k := range set.Keys {
		if k.Algorithm != "ML-DSA-44" {
			t.Errorf("JWKS still lists an %s key", k.Algorithm)
		}
	}
}

// A token must not be able to choose an algorithm other than its key's.
func TestAlgorithmBoundToKey(t *testing.T) {
	ctx := context.Background()
	for _, keyAlg := range allAlgorithms {
		a := newTestAuthorizer(t, WithSigningAlgorithm(keyAlg))
		now := time.Now().Unix()
		for _, tokAlg := range allAlgorithms {
			tok := jwt.NewWithClaims(tokAlg.spec().method, jwt.MapClaims{
				"sub": "bob", "iat": now, "exp": now + 60, "jti": uuid.NewString(), "typ": "access"})
			tok.Header["typ"] = headerTypeAccess
			tok.Header["kid"] = a.keys.current.Load().id.String()
			signer := a.keys.current.Load().private
			if tokAlg != keyAlg {
				signer = newSigner(t, tokAlg)
			}
			s, err := tok.SignedString(signer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.VerifyAccessToken(ctx, s)
			if tokAlg == keyAlg && err != nil {
				t.Errorf("%s: baseline rejected: %v", keyAlg, err)
			}
			if tokAlg != keyAlg && (!errors.Is(err, ErrInvalidToken) || !strings.Contains(err.Error(), "is not an "+string(tokAlg)+" key")) {
				t.Errorf("%s token with an %s kid: err = %v", tokAlg, keyAlg, err)
			}
		}
	}
}

func TestMLDSAMethodRejectsWrongKeys(t *testing.T) {
	m := AlgorithmMLDSA44.spec().method
	for name, k := range map[string]crypto.Signer{
		"ES256":     newSigner(t, AlgorithmES256),
		"ML-DSA-65": newSigner(t, AlgorithmMLDSA65),
	} {
		if _, err := m.Sign("x", k); err == nil {
			t.Errorf("signed with an %s key", name)
		}
		if err := m.Verify("x", make([]byte, mldsa.MLDSA44SignatureSize), k.Public()); err == nil {
			t.Errorf("verified with an %s key", name)
		}
	}
}

func TestVerificationKeyEncoding(t *testing.T) {
	forEachAlgorithm(t, func(t *testing.T, alg Algorithm) {
		vk := &VerificationKey{ID: uuid.New()}
		vk.setKey(newSigner(t, alg).Public())
		der, err := vk.MarshalPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		// Decoding replaces a key of another kind.
		got := &VerificationKey{}
		got.setKey(newSigner(t, AlgorithmES256).Public())
		if err := got.UnmarshalPublicKey(der); err != nil {
			t.Fatal(err)
		}
		if !got.Key().(interface{ Equal(crypto.PublicKey) bool }).Equal(vk.Key()) || got.Algorithm() != alg {
			t.Errorf("round trip changed the key; algorithm = %q", got.Algorithm())
		}
		if (got.PublicKey != nil) != (alg == AlgorithmES256) {
			t.Error("PublicKey must be set exactly for ES256 keys")
		}
		if _, err := ParsePublicKey(der); (err == nil) != (alg == AlgorithmES256) {
			t.Errorf("ParsePublicKey: err = %v", err)
		}
	})

	if k := (&VerificationKey{}); k.Key() != nil || k.Algorithm() != "" {
		t.Error("empty key is not reported as nil")
	}

	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(edPub)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	// An algorithm not even crypto/x509 knows: Ed25519's OID, altered.
	unknown := bytes.Replace(edDER, []byte{0x2b, 0x65, 0x70}, []byte{0x2b, 0x65, 0x7f}, 1)
	for name, der := range map[string][]byte{"Ed25519": edDER, "P-384": p384DER, "unknown OID": unknown} {
		if err := new(VerificationKey).UnmarshalPublicKey(der); !errors.Is(err, ErrUnsupportedKey) {
			t.Errorf("%s: err = %v; want ErrUnsupportedKey", name, err)
		}
	}
	if err := new(VerificationKey).UnmarshalPublicKey([]byte("junk")); err == nil || errors.Is(err, ErrUnsupportedKey) {
		t.Errorf("junk: err = %v; want a different error", err)
	}
}

// legacyKeyStore decodes keys the way stores did before ML-DSA support.
type legacyKeyStore struct{ *MemoryKeyStore }

func (s legacyKeyStore) ListKeys(ctx context.Context) ([]*VerificationKey, error) {
	keys, err := s.MemoryKeyStore.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		der, err := k.MarshalPublicKey()
		if err != nil {
			return nil, err
		}
		if k.PublicKey, err = ParsePublicKey(der); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

func TestNewRejectsKeyStoreWithoutAlgorithmSupport(t *testing.T) {
	ctx := context.Background()
	store := legacyKeyStore{NewMemoryKeyStore()}
	existing := newTestAuthorizer(t, WithKeyStore(store))

	_, err := New(ctx, WithLogger(discardLogger), WithKeyStore(store), WithSigningAlgorithm(AlgorithmMLDSA44))
	if err == nil || !strings.Contains(err.Error(), "UnmarshalPublicKey") {
		t.Fatalf("err = %v; want a hint to use UnmarshalPublicKey", err)
	}
	// The unreadable key was withdrawn, so other instances still work.
	if _, err := existing.JWKS(ctx); err != nil {
		t.Errorf("store left broken for other instances: %v", err)
	}
}

func TestNewWithStoreProblems(t *testing.T) {
	ctx := context.Background()
	keys := newFaultyKeyStore()
	keys.fail(&keys.listErr, errTest)
	keys.fail(&keys.deleteErr, errTest)
	if _, err := New(ctx, WithLogger(discardLogger), WithKeyStore(keys), WithSigningAlgorithm(AlgorithmMLDSA44)); !errors.Is(err, errTest) {
		t.Errorf("err = %v; want the store's error", err)
	}

	// A store that merely does not list the key yet only causes a warning.
	var log bytes.Buffer
	a := newTestAuthorizer(t, WithKeyStore(laggingKeyStore{NewMemoryKeyStore()}),
		WithSigningAlgorithm(AlgorithmMLDSA44), WithLogger(slog.New(slog.NewTextHandler(&log, nil))))
	if !strings.Contains(log.String(), "does not list") {
		t.Errorf("no warning logged: %q", log.String())
	}
	if _, err := a.IssueAccessToken("bob", nil); err != nil {
		t.Error(err)
	}
}

// laggingKeyStore never lists any keys.
type laggingKeyStore struct{ *MemoryKeyStore }

func (laggingKeyStore) ListKeys(context.Context) ([]*VerificationKey, error) { return nil, nil }

func TestAlgorithmConfig(t *testing.T) {
	tests := map[string]struct {
		signing Algorithm
		verify  []Algorithm
		ok      bool
	}{
		"empty":                       {"", nil, true},
		"empty means ES256":           {"", []Algorithm{AlgorithmES256}, true},
		"signing accepted":            {AlgorithmMLDSA44, []Algorithm{AlgorithmES256, AlgorithmMLDSA44}, true},
		"signing not accepted":        {AlgorithmMLDSA44, []Algorithm{AlgorithmES256}, false},
		"default not accepted":        {"", []Algorithm{AlgorithmMLDSA44}, false},
		"unknown signing":             {"none", nil, false},
		"symmetric signing":           {"HS256", nil, false},
		"unknown verification":        {AlgorithmES256, []Algorithm{AlgorithmES256, "RS256"}, false},
		"names are case-sensitive":    {"es256", nil, false},
		"empty verification is wrong": {AlgorithmES256, []Algorithm{AlgorithmES256, ""}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.SigningAlgorithm, cfg.VerificationAlgorithms = tt.signing, tt.verify
			if err := cfg.Validate(); (err == nil) != tt.ok {
				t.Errorf("err = %v; want ok = %v", err, tt.ok)
			}
		})
	}

	// A Config built without DefaultConfig keeps signing with ES256.
	a := newTestAuthorizer(t, WithSigningAlgorithm(""))
	if got := a.keys.current.Load().alg.name; got != AlgorithmES256 {
		t.Errorf("default algorithm = %s", got)
	}
}

func TestCookieSizes(t *testing.T) {
	forEachAlgorithm(t, func(t *testing.T, alg Algorithm) {
		var log bytes.Buffer
		a := newTestAuthorizer(t, WithSigningAlgorithm(alg), WithAuthCookie("token"),
			WithIssuer("https://auth.example.com"), WithAudience("https://api.example.com"),
			WithLogger(slog.New(slog.NewTextHandler(&log, nil))))
		tok, err := a.IssueAccessToken("bob", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("token size: %d bytes", len(tok))
		fits := len("token")+len(tok) <= maxCookieSize
		if want := alg == AlgorithmES256 || alg == AlgorithmMLDSA44; fits != want {
			t.Errorf("fits in a cookie = %v; want %v", fits, want)
		}
		if warned := strings.Contains(log.String(), "too large"); warned == fits {
			t.Errorf("warned = %v, fits = %v", warned, fits)
		}
	})
}

func BenchmarkAlgorithms(b *testing.B) {
	for _, alg := range allAlgorithms {
		spec := alg.spec()
		k, err := spec.generate()
		if err != nil {
			b.Fatal(err)
		}
		msg := strings.Repeat("x", 300)
		sig, err := spec.method.Sign(msg, k)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Sign/"+string(alg), func(b *testing.B) {
			for b.Loop() {
				_, _ = spec.method.Sign(msg, k)
			}
		})
		b.Run("Verify/"+string(alg), func(b *testing.B) {
			for b.Loop() {
				_ = spec.method.Verify(msg, sig, k.Public())
			}
		})
	}
}
