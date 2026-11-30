package inthra

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// RecoveryService exposes password recovery. Reset links point at your own
// frontend; the token is passed back to ResetPassword by your application.
type RecoveryService struct {
	client *Client
}

// RequestReset asks Inthra to email a reset link. The response is identical
// whether the account exists, so callers must not use it for account lookup.
func (s *RecoveryService) RequestReset(ctx context.Context, projectID string, req ForgotPasswordRequest) (*MessageResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	pid, err := s.client.resolveProjectID(projectID)
	if err != nil {
		return nil, err
	}
	var out MessageResponse
	err = s.client.do(ctx, requestOptions{
		method: http.MethodPost,
		path:   projectPath(pid, "/password/forgot"),
		body:   req,
		out:    &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ResetPassword consumes a single-use reset token and sets a new password.
// It does not sign the user in; the old sessions are revoked server-side.
func (s *RecoveryService) ResetPassword(ctx context.Context, projectID string, req PasswordResetRequest) (*MessageResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	pid, err := s.client.resolveProjectID(projectID)
	if err != nil {
		return nil, err
	}
	var out MessageResponse
	err = s.client.do(ctx, requestOptions{
		method: http.MethodPost,
		path:   projectPath(pid, "/password/reset"),
		body:   req,
		out:    &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (r ForgotPasswordRequest) validate() error {
	if strings.TrimSpace(r.Email) == "" {
		return fmt.Errorf("inthra: email is required")
	}
	return nil
}

func (r PasswordResetRequest) validate() error {
	if strings.TrimSpace(r.Token) == "" {
		return fmt.Errorf("inthra: reset token is required")
	}
	if r.NewPassword == "" {
		return fmt.Errorf("inthra: new password is required")
	}
	return nil
}
