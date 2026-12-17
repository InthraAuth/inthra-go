package inthra

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultBaseURL = "https://inthra.dev/api"

// Client is a server-side client for Inthra's public project API.
type Client struct {
	apiKey      string
	projectID   string
	baseURL     string
	issuer      string
	agentIssuer string
	jwksURL     string
	http        *http.Client

	Auth           *AuthService
	EmailTemplates *EmailTemplatesService
	Passwordless   *PasswordlessService
	Recovery       *RecoveryService
	Email          *EmailService
	Users          *UsersService
	Sessions       *SessionsService
	OAuth          *OAuthService
	Tokens         *TokensService
}

// Option configures a Client.
type Option func(*Client)

// WithBaseURL overrides the API base URL. The default is https://inthra.dev/api.
func WithBaseURL(baseURL string) Option {
	return func(c *Client) {
		c.baseURL = strings.TrimRight(baseURL, "/")
	}
}

// WithProjectID sets the default project for services whose methods accept
// an optional project ID (passwordless, recovery, email).
func WithProjectID(projectID string) Option {
	return func(c *Client) { c.projectID = projectID }
}

// WithHTTPClient overrides the HTTP client.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) { c.http = httpClient }
}

// WithIssuer sets the expected access-token issuer. The default is inthra.dev.
func WithIssuer(issuer string) Option {
	return func(c *Client) { c.issuer = issuer }
}

// WithJWKSURL overrides the JWKS URL. By default it is derived from the API
// base URL: <baseURL>/.well-known/jwks.json.
func WithJWKSURL(jwksURL string) Option {
	return func(c *Client) { c.jwksURL = jwksURL }
}

// WithAgentIssuer sets the authorization-server issuer expected in agent
// access tokens. The default is the origin of the API base URL, which is
// https://inthra.dev for the hosted API and http://localhost:8080 in local
// development.
func WithAgentIssuer(issuer string) Option {
	return func(c *Client) { c.agentIssuer = issuer }
}

// New creates a client. The key is a project credential created in the Inthra dashboard.
func New(apiKey string, opts ...Option) (*Client, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("inthra: api key is required")
	}
	c := &Client{
		apiKey:  apiKey,
		baseURL: defaultBaseURL,
		issuer:  "inthra.dev",
		http:    &http.Client{Timeout: 30 * time.Second},
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.baseURL == "" {
		return nil, fmt.Errorf("inthra: base URL is required")
	}
	if c.issuer == "" {
		return nil, fmt.Errorf("inthra: issuer is required")
	}
	if c.jwksURL == "" {
		c.jwksURL = c.baseURL + "/.well-known/jwks.json"
	}
	if c.agentIssuer == "" {
		origin, err := url.Parse(c.baseURL)
		if err != nil || origin.Scheme == "" || origin.Host == "" {
			return nil, fmt.Errorf("inthra: base URL is not absolute: %q", c.baseURL)
		}
		c.agentIssuer = origin.Scheme + "://" + origin.Host
	}
	c.Auth = &AuthService{client: c}
	c.EmailTemplates = &EmailTemplatesService{client: c}
	c.Passwordless = &PasswordlessService{client: c}
	c.Recovery = &RecoveryService{client: c}
	c.Email = &EmailService{client: c}
	c.Users = &UsersService{client: c}
	c.Sessions = &SessionsService{client: c}
	c.OAuth = &OAuthService{client: c}
	c.Tokens = &TokensService{client: c, jwks: newJWKSCache(c)}
	return c, nil
}

type requestOptions struct {
	method string
	path   string
	body   any
	out    any
}

func (c *Client) do(ctx context.Context, opts requestOptions) error {
	var body io.Reader
	if opts.body != nil {
		raw, err := json.Marshal(opts.body)
		if err != nil {
			return fmt.Errorf("inthra: encode request: %w", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, opts.method, c.baseURL+opts.path, body)
	if err != nil {
		return fmt.Errorf("inthra: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if opts.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("inthra: request failed: %w", err)
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return fmt.Errorf("inthra: read response: %w", err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		apiErr := &Error{Status: res.StatusCode}
		var payload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &payload)
		if payload.Error != "" {
			apiErr.Message = payload.Error
		} else {
			apiErr.Message = "request failed"
		}
		return apiErr
	}
	if opts.out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, opts.out); err != nil {
			return fmt.Errorf("inthra: decode response: %w", err)
		}
	}
	return nil
}
