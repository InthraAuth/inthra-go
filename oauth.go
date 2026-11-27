package inthra

import (
	"context"
	"net/http"
	"net/url"
)

// OAuthService exposes server-side OAuth flow helpers.
type OAuthService struct {
	client *Client
}

// Exchange converts a one-time inthra_code into a session or MFA challenge.
func (s *OAuthService) Exchange(ctx context.Context, code string) (*OAuthExchangeResponse, error) {
	var out OAuthExchangeResponse
	err := s.client.do(ctx, requestOptions{
		method: http.MethodPost,
		path:   "/v1/oauth/exchange",
		body:   map[string]string{"code": code},
		out:    &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// StartRequiredMFAEnrollment starts required TOTP enrollment after OAuth sign-in.
func (s *OAuthService) StartRequiredMFAEnrollment(ctx context.Context, req OAuthMFAEnrollmentRequest) (*OAuthMFAEnrollmentResponse, error) {
	var out OAuthMFAEnrollmentResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: "/v1/oauth/mfa/enroll", body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// CompleteRequiredMFAEnrollment verifies enrollment and issues a session.
func (s *OAuthService) CompleteRequiredMFAEnrollment(ctx context.Context, req OAuthMFAVerifyRequest) (*LoginResponse, error) {
	var out LoginResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: "/v1/oauth/mfa/verify", body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// AuthorizationURL builds the browser redirect URL for an OAuth sign-in.
func (s *OAuthService) AuthorizationURL(projectID, provider, redirectURI string) string {
	u, err := url.Parse(s.client.baseURL + projectPath(projectID, "/oauth/"+provider+"/authorize"))
	if err != nil {
		return ""
	}
	query := u.Query()
	query.Set("redirect_uri", redirectURI)
	u.RawQuery = query.Encode()
	return u.String()
}
