package inthra

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	maxAccessTokenLength = 8192
	clockSkew            = 60 * time.Second
	defaultJWKSCacheTTL  = 300 * time.Second
	minJWKSCacheTTL      = 30 * time.Second
	maxJWKSCacheTTL      = time.Hour
	forcedRefreshMinGap  = 10 * time.Second
	maxJWKSBodyBytes     = 1 << 20
)

// AccessTokenClaims is the verified payload of an Inthra end-user access
// token. The audience is bound to exactly one project.
type AccessTokenClaims struct {
	Issuer    string
	Subject   string
	Audience  string
	ExpiresAt time.Time
	IssuedAt  time.Time
	TokenID   string
	TokenUse  string
	UserID    string
	ProjectID string
	SessionID string
}

// TokenVerificationError reports why local access-token verification failed.
type TokenVerificationError struct {
	Message string
}

func (e *TokenVerificationError) Error() string { return e.Message }

// TokensService verifies end-user access tokens against the public JWKS
// document. Keys are cached for the document's max-age and refetched when an
// unknown kid appears, so rotation needs no client configuration.
type TokensService struct {
	client *Client
	jwks   *jwksCache
}

// Verify verifies an access token for the client's default project, set with
// WithProjectID.
func (s *TokensService) Verify(ctx context.Context, token string) (*AccessTokenClaims, error) {
	if s.client.projectID == "" {
		return nil, &TokenVerificationError{Message: "inthra: project id is required to verify an access token"}
	}
	return s.VerifyForProject(ctx, token, s.client.projectID)
}

// VerifyForProject verifies an access token for an explicit project id.
func (s *TokensService) VerifyForProject(ctx context.Context, token, projectID string) (*AccessTokenClaims, error) {
	if projectID == "" {
		return nil, &TokenVerificationError{Message: "inthra: project id is required to verify an access token"}
	}
	if token == "" {
		return nil, &TokenVerificationError{Message: "inthra: access token is empty"}
	}
	if len(token) > maxAccessTokenLength {
		return nil, &TokenVerificationError{Message: "inthra: access token is too large"}
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(s.client.issuer),
		jwt.WithAudience(projectID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkew),
	)

	claims := &accessTokenClaims{}
	parsed, err := parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, &TokenVerificationError{Message: "inthra: access token has no key id"}
		}
		return s.jwks.key(ctx, kid)
	})
	if err != nil {
		var verificationErr *TokenVerificationError
		if errors.As(err, &verificationErr) {
			return nil, verificationErr
		}
		return nil, &TokenVerificationError{Message: fmt.Sprintf("inthra: access token verification failed: %v", err)}
	}

	if parsed.Header["typ"] != "at+jwt" {
		return nil, &TokenVerificationError{Message: "inthra: unexpected access token type"}
	}
	if claims.TokenUse != "access" {
		return nil, &TokenVerificationError{Message: "inthra: not an access token"}
	}
	if claims.Subject == "" {
		return nil, &TokenVerificationError{Message: "inthra: access token has no subject"}
	}
	if claims.UserID != "" && claims.UserID != claims.Subject {
		return nil, &TokenVerificationError{Message: "inthra: access token user_id does not match the subject"}
	}
	if claims.ProjectID != "" && claims.ProjectID != projectID {
		return nil, &TokenVerificationError{Message: "inthra: access token project_id does not match the audience"}
	}
	if claims.ExpiresAt == nil {
		return nil, &TokenVerificationError{Message: "inthra: access token has no expiry"}
	}

	var issuedAt time.Time
	if claims.IssuedAt != nil {
		issuedAt = claims.IssuedAt.Time
	}
	var audience string
	if len(claims.Audience) > 0 {
		audience = claims.Audience[0]
	}

	return &AccessTokenClaims{
		Issuer:    claims.Issuer,
		Subject:   claims.Subject,
		Audience:  audience,
		ExpiresAt: claims.ExpiresAt.Time,
		IssuedAt:  issuedAt,
		TokenID:   claims.ID,
		TokenUse:  claims.TokenUse,
		UserID:    claims.UserID,
		ProjectID: claims.ProjectID,
		SessionID: claims.SessionID,
	}, nil
}

type accessTokenClaims struct {
	jwt.RegisteredClaims
	TokenUse  string `json:"token_use"`
	UserID    string `json:"user_id"`
	ProjectID string `json:"project_id"`
	SessionID string `json:"session_id"`
}

type jwksCache struct {
	url    string
	client *http.Client

	fetchMu sync.Mutex
	mu      sync.Mutex

	keys       map[string]*rsa.PublicKey
	expiresAt  time.Time
	etag       string
	lastForced time.Time
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func newJWKSCache(client *Client) *jwksCache {
	return &jwksCache{
		url:    client.jwksURL,
		client: client.http,
		keys:   make(map[string]*rsa.PublicKey),
	}
}

func (c *jwksCache) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	key := c.keys[kid]
	fresh := time.Now().Before(c.expiresAt)
	c.mu.Unlock()
	if key != nil && fresh {
		return key, nil
	}

	if err := c.refresh(ctx, false); err != nil {
		return nil, err
	}
	c.mu.Lock()
	key = c.keys[kid]
	c.mu.Unlock()
	if key != nil {
		return key, nil
	}

	// The key may have rotated since the cached document was fetched.
	if err := c.refresh(ctx, true); err != nil {
		return nil, err
	}
	c.mu.Lock()
	key = c.keys[kid]
	c.mu.Unlock()
	if key == nil {
		return nil, &TokenVerificationError{Message: fmt.Sprintf("inthra: unknown access token key id %q", kid)}
	}
	return key, nil
}

func (c *jwksCache) refresh(ctx context.Context, force bool) error {
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()

	now := time.Now()
	c.mu.Lock()
	if !force && len(c.keys) > 0 && now.Before(c.expiresAt) {
		c.mu.Unlock()
		return nil
	}
	if force && now.Sub(c.lastForced) < forcedRefreshMinGap {
		c.mu.Unlock()
		return nil
	}
	if force {
		c.lastForced = now
	}
	etag := c.etag
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return &TokenVerificationError{Message: fmt.Sprintf("inthra: create JWKS request: %v", err)}
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	res, err := c.client.Do(req)
	if err != nil {
		return &TokenVerificationError{Message: fmt.Sprintf("inthra: JWKS request failed: %v", err)}
	}
	defer res.Body.Close()

	ttl := jwksCacheTTL(res.Header.Get("Cache-Control"))
	if res.StatusCode == http.StatusNotModified {
		if etag == "" {
			return &TokenVerificationError{Message: "inthra: JWKS returned not-modified without a cached document"}
		}
		c.mu.Lock()
		c.expiresAt = time.Now().Add(ttl)
		c.mu.Unlock()
		return nil
	}
	if res.StatusCode != http.StatusOK {
		return &TokenVerificationError{Message: fmt.Sprintf("inthra: JWKS request failed with status %d", res.StatusCode)}
	}

	raw, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSBodyBytes))
	if err != nil {
		return &TokenVerificationError{Message: fmt.Sprintf("inthra: read JWKS: %v", err)}
	}
	var document jwksDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		return &TokenVerificationError{Message: "inthra: JWKS document is malformed"}
	}

	keys := make(map[string]*rsa.PublicKey, len(document.Keys))
	for _, entry := range document.Keys {
		if entry.Kty != "RSA" || entry.Kid == "" || entry.N == "" || entry.E == "" {
			return &TokenVerificationError{Message: "inthra: JWKS contains an invalid key"}
		}
		if (entry.Use != "" && entry.Use != "sig") || (entry.Alg != "" && entry.Alg != "RS256") {
			continue
		}
		if _, exists := keys[entry.Kid]; exists {
			return &TokenVerificationError{Message: fmt.Sprintf("inthra: JWKS contains duplicate key id %q", entry.Kid)}
		}
		publicKey, err := parseRSAPublicKey(entry.N, entry.E)
		if err != nil {
			return &TokenVerificationError{Message: fmt.Sprintf("inthra: JWKS key %q is invalid", entry.Kid)}
		}
		keys[entry.Kid] = publicKey
	}
	if len(keys) == 0 {
		return &TokenVerificationError{Message: "inthra: JWKS contains no usable keys"}
	}

	c.mu.Lock()
	c.keys = keys
	c.expiresAt = time.Now().Add(ttl)
	c.etag = res.Header.Get("ETag")
	c.mu.Unlock()
	return nil
}

func parseRSAPublicKey(modulusB64, exponentB64 string) (*rsa.PublicKey, error) {
	modulus, err := base64.RawURLEncoding.DecodeString(modulusB64)
	if err != nil || len(modulus) == 0 {
		return nil, errors.New("invalid modulus")
	}
	exponentBytes, err := base64.RawURLEncoding.DecodeString(exponentB64)
	if err != nil || len(exponentBytes) == 0 || len(exponentBytes) > 4 {
		return nil, errors.New("invalid exponent")
	}
	exponent := 0
	for _, b := range exponentBytes {
		exponent = exponent<<8 | int(b)
	}
	if exponent < 3 {
		return nil, errors.New("invalid exponent")
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: exponent}
	if key.N.BitLen() < 2048 {
		return nil, errors.New("key too small")
	}
	return key, nil
}

func jwksCacheTTL(header string) time.Duration {
	lower := strings.ToLower(header)
	if strings.Contains(lower, "no-store") || strings.Contains(lower, "no-cache") {
		return 0
	}
	for _, part := range strings.Split(lower, ",") {
		value, ok := strings.CutPrefix(strings.TrimSpace(part), "max-age=")
		if !ok {
			continue
		}
		seconds, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		ttl := time.Duration(seconds) * time.Second
		if ttl < minJWKSCacheTTL {
			return minJWKSCacheTTL
		}
		if ttl > maxJWKSCacheTTL {
			return maxJWKSCacheTTL
		}
		return ttl
	}
	return defaultJWKSCacheTTL
}
