package inthra

import (
	"context"
	"net/http"
)

// AuthService exposes project API-key authentication operations.
type AuthService struct {
	client *Client
}

func projectPath(projectID, suffix string) string {
	return "/v1/projects/" + projectID + suffix
}

// Signup creates an end user in a project.
func (s *AuthService) Signup(ctx context.Context, projectID string, req SignupRequest) (*SignupResponse, error) {
	var out SignupResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/signup"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// LoginWithEmail authenticates with email and password.
func (s *AuthService) LoginWithEmail(ctx context.Context, projectID string, req LoginEmailRequest) (*LoginResponse, error) {
	var out LoginResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/login"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// LoginWithUsername authenticates with username and password.
func (s *AuthService) LoginWithUsername(ctx context.Context, projectID string, req LoginUsernameRequest) (*LoginResponse, error) {
	var out LoginResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/login"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// RequestEmailOTP sends a one-time code to an existing verified user.
func (s *AuthService) RequestEmailOTP(ctx context.Context, projectID string, req EmailOTPRequest) (*MessageResponse, error) {
	var out MessageResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/login/otp/request"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// LoginWithEmailOTP completes sign-in with an email OTP code.
func (s *AuthService) LoginWithEmailOTP(ctx context.Context, projectID string, req EmailOTPLoginRequest) (*LoginResponse, error) {
	var out LoginResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/login/otp"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// CompleteMFA completes an MFA challenge from any login response.
func (s *AuthService) CompleteMFA(ctx context.Context, projectID string, req MFALoginRequest) (*LoginResponse, error) {
	var out LoginResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/login/mfa"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyEmail confirms an end-user email address.
func (s *AuthService) VerifyEmail(ctx context.Context, projectID string, req VerifyEmailRequest) (*MessageResponse, error) {
	var out MessageResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/verify"), body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Refresh rotates a refresh token for a new token pair.
func (s *AuthService) Refresh(ctx context.Context, req RefreshRequest) (*LoginResponse, error) {
	var out LoginResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodPost, path: "/v1/refresh", body: req, out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// AuthMethods lists enabled sign-in methods for a project.
func (s *AuthService) AuthMethods(ctx context.Context, projectID string) (*AuthMethodsResponse, error) {
	var out AuthMethodsResponse
	err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: projectPath(projectID, "/auth-methods"), out: &out})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
