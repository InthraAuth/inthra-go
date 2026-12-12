package inthra

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type jwksFixture struct {
	mu     sync.Mutex
	keys   []jwk
	hits   int32
	server *httptest.Server
}

func newJWKSFixture(t *testing.T, keys ...jwk) *jwksFixture {
	t.Helper()
	fixture := &jwksFixture{keys: keys}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		atomic.AddInt32(&fixture.hits, 1)
		fixture.mu.Lock()
		document := jwksDocument{Keys: append([]jwk(nil), fixture.keys...)}
		fixture.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", `"test"`)
		_ = json.NewEncoder(w).Encode(document)
	}))
	t.Cleanup(fixture.server.Close)
	return fixture
}

func (f *jwksFixture) setKeys(keys ...jwk) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

func (f *jwksFixture) count() int32 {
	return atomic.LoadInt32(&f.hits)
}

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func publicJWK(key *rsa.PublicKey, kid string) jwk {
	return jwk{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func newTestClient(t *testing.T, fixture *jwksFixture) *Client {
	t.Helper()
	client, err := New("inthra_test", WithBaseURL(fixture.server.URL), WithProjectID("project-1"))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return client
}

func accessClaims(overrides map[string]any) jwt.MapClaims {
	now := time.Now()
	claims := jwt.MapClaims{
		"iss":        "inthra.dev",
		"sub":        "user-1",
		"aud":        "project-1",
		"iat":        now.Add(-time.Minute).Unix(),
		"exp":        now.Add(10 * time.Minute).Unix(),
		"jti":        "token-1",
		"token_use":  "access",
		"user_id":    "user-1",
		"project_id": "project-1",
		"session_id": "session-1",
	}
	for key, value := range overrides {
		claims[key] = value
	}
	return claims
}

func signToken(t *testing.T, method jwt.SigningMethod, key any, kid string, claims jwt.Claims) string {
	t.Helper()
	return signTokenWithType(t, method, key, kid, "at+jwt", claims)
}

func signTokenWithType(t *testing.T, method jwt.SigningMethod, key any, kid, typ string, claims jwt.Claims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid
	token.Header["typ"] = typ
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func TestVerifyAccessToken(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(nil))
	claims, err := client.Tokens.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Subject != "user-1" || claims.Audience != "project-1" || claims.TokenUse != "access" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.UserID != "user-1" || claims.ProjectID != "project-1" || claims.SessionID != "session-1" {
		t.Fatalf("unexpected project claims: %+v", claims)
	}
	if fixture.count() != 1 {
		t.Fatalf("expected one JWKS fetch, got %d", fixture.count())
	}
}

func TestVerifyRejectsWrongProject(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(nil))
	if _, err := client.Tokens.VerifyForProject(context.Background(), token, "project-2"); err == nil {
		t.Fatal("expected a project mismatch to fail")
	}
}

func TestVerifyRejectsExpiredToken(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	now := time.Now()
	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(map[string]any{
		"iat": now.Add(-3 * time.Minute).Unix(),
		"exp": now.Add(-2 * time.Minute).Unix(),
	}))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected an expired token to fail")
	}
}

func TestVerifyRejectsFutureIssuedAt(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(map[string]any{
		"iat": time.Now().Add(2 * time.Minute).Unix(),
	}))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a future issue time to fail")
	}
}

func TestVerifyRejectsSymmetricToken(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodHS256, []byte("secret"), "key-1", accessClaims(nil))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected an HS256 token to fail")
	}
}

func TestVerifyRejectsUnsignedToken(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "key-1", accessClaims(nil))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected an unsigned token to fail")
	}
}

func TestVerifyRejectsUnknownKID(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-2", accessClaims(nil))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected an unknown kid to fail")
	}
	if fixture.count() != 2 {
		t.Fatalf("expected one initial and one forced fetch, got %d", fixture.count())
	}
}

func TestVerifyRejectsWrongTokenType(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signTokenWithType(t, jwt.SigningMethodRS256, key, "key-1", "JWT", accessClaims(nil))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a JWT typ to fail")
	}
}

func TestVerifyRejectsRefreshToken(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(map[string]any{"token_use": "refresh"}))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a refresh token to fail")
	}
}

func TestVerifyRejectsWrongIssuer(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(map[string]any{"iss": "other"}))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a wrong issuer to fail")
	}
}

func TestVerifyRejectsMismatchedUserAndProjectClaims(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	for name, overrides := range map[string]map[string]any{
		"user":    {"user_id": "user-2"},
		"project": {"project_id": "project-2"},
	} {
		t.Run(name, func(t *testing.T) {
			token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(overrides))
			if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
				t.Fatal("expected a claim mismatch to fail")
			}
		})
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(nil))
	parts := strings.Split(token, ".")
	parts[2] = strings.Repeat("A", len(parts[2]))
	if _, err := client.Tokens.Verify(context.Background(), strings.Join(parts, ".")); err == nil {
		t.Fatal("expected a tampered signature to fail")
	}
}

func TestVerifyCachesJWKS(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)
	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(nil))

	for range 2 {
		if _, err := client.Tokens.Verify(context.Background(), token); err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	if fixture.count() != 1 {
		t.Fatalf("expected the JWKS to be cached, got %d fetches", fixture.count())
	}
}

func TestVerifyRefetchesOnRotation(t *testing.T) {
	first := testRSAKey(t)
	second := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&first.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	if _, err := client.Tokens.Verify(context.Background(), signToken(t, jwt.SigningMethodRS256, first, "key-1", accessClaims(nil))); err != nil {
		t.Fatalf("first verify: %v", err)
	}

	fixture.setKeys(publicJWK(&first.PublicKey, "key-1"), publicJWK(&second.PublicKey, "key-2"))
	if _, err := client.Tokens.Verify(context.Background(), signToken(t, jwt.SigningMethodRS256, second, "key-2", accessClaims(nil))); err != nil {
		t.Fatalf("second verify after rotation: %v", err)
	}
	if fixture.count() != 2 {
		t.Fatalf("expected a refetch after rotation, got %d fetches", fixture.count())
	}
}

func TestVerifyRejectsDuplicateKID(t *testing.T) {
	key := testRSAKey(t)
	entry := publicJWK(&key.PublicKey, "key-1")
	fixture := newJWKSFixture(t, entry, entry)
	client := newTestClient(t, fixture)

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(nil))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a duplicate kid to fail")
	}
}

func TestVerifyRejectsOversizedToken(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client := newTestClient(t, fixture)

	if _, err := client.Tokens.Verify(context.Background(), strings.Repeat("a", maxAccessTokenLength+1)); err == nil {
		t.Fatal("expected an oversized token to fail")
	}
}

func TestVerifyRequiresProjectID(t *testing.T) {
	key := testRSAKey(t)
	fixture := newJWKSFixture(t, publicJWK(&key.PublicKey, "key-1"))
	client, err := New("inthra_test", WithBaseURL(fixture.server.URL))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	token := signToken(t, jwt.SigningMethodRS256, key, "key-1", accessClaims(nil))
	if _, err := client.Tokens.Verify(context.Background(), token); err == nil {
		t.Fatal("expected a missing project id to fail")
	}
	if _, err := client.Tokens.VerifyForProject(context.Background(), token, "project-1"); err != nil {
		t.Fatalf("verify for project: %v", err)
	}
}
