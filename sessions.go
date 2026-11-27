package inthra

import (
	"context"
	"net/http"
)

// SessionsService exposes session administration.
type SessionsService struct {
	client *Client
}

// ListProject returns active sessions in a project.
func (s *SessionsService) ListProject(ctx context.Context, projectID string) ([]Session, error) {
	var out []Session
	if err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: projectPath(projectID, "/sessions"), out: &out}); err != nil {
		return nil, err
	}
	return out, nil
}

// ListUser returns active sessions for one user.
func (s *SessionsService) ListUser(ctx context.Context, projectID, userID string) ([]Session, error) {
	var out []Session
	if err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: projectPath(projectID, "/users/"+userID+"/sessions"), out: &out}); err != nil {
		return nil, err
	}
	return out, nil
}

// Revoke revokes one session.
func (s *SessionsService) Revoke(ctx context.Context, projectID, sessionID string) error {
	return s.client.do(ctx, requestOptions{method: http.MethodDelete, path: projectPath(projectID, "/sessions/"+sessionID)})
}

// RevokeAllForUser revokes all sessions belonging to one user.
func (s *SessionsService) RevokeAllForUser(ctx context.Context, projectID, userID string) error {
	return s.client.do(ctx, requestOptions{method: http.MethodDelete, path: projectPath(projectID, "/users/"+userID+"/sessions")})
}
