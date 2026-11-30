package inthra

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// PasswordlessService exposes passwordless customer access.
type PasswordlessService struct {
	client *Client
}

// RequestPasswordlessCode sends a one-time access code to a customer email.
func (s *PasswordlessService) RequestPasswordlessCode(ctx context.Context, email string) (*MessageResponse, error) {
	projectID, err := s.client.requiredProjectID()
	if err != nil {
		return nil, err
	}
	var out MessageResponse
	err = s.client.do(ctx, requestOptions{
		method: http.MethodPost,
		path:   projectPath(projectID, "/passwordless/request-code"),
		body:   EmailOTPRequest{Email: email},
		out:    &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyPasswordlessCode verifies the code and authenticates the customer.
func (s *PasswordlessService) VerifyPasswordlessCode(ctx context.Context, email, code string) (*LoginResponse, error) {
	projectID, err := s.client.requiredProjectID()
	if err != nil {
		return nil, err
	}
	var out LoginResponse
	err = s.client.do(ctx, requestOptions{
		method: http.MethodPost,
		path:   projectPath(projectID, "/passwordless/verify-code"),
		body:   EmailOTPLoginRequest{Email: email, Code: code},
		out:    &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) requiredProjectID() (string, error) {
	if c.projectID == "" {
		return "", fmt.Errorf("inthra: project ID is required; use WithProjectID")
	}
	return c.projectID, nil
}

// resolveProjectID lets a method take an explicit project ID while still
// respecting WithProjectID when the argument is omitted.
func (c *Client) resolveProjectID(projectID string) (string, error) {
	if strings.TrimSpace(projectID) != "" {
		return projectID, nil
	}
	return c.requiredProjectID()
}
