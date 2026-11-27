package inthra

import (
	"context"
	"net/http"
	"strconv"
)

// UsersService exposes project user administration.
type UsersService struct {
	client *Client
}

// List returns users in a project.
func (s *UsersService) List(ctx context.Context, projectID string, query ListUsersQuery) ([]User, error) {
	path := projectPath(projectID, "/users")
	if query.Limit > 0 || query.Offset > 0 {
		path += "?limit=" + strconv.Itoa(query.Limit) + "&offset=" + strconv.Itoa(query.Offset)
	}
	var out []User
	if err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: path, out: &out}); err != nil {
		return nil, err
	}
	return out, nil
}

// Get returns one project user.
func (s *UsersService) Get(ctx context.Context, projectID, userID string) (*User, error) {
	var out User
	if err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: projectPath(projectID, "/users/"+userID), out: &out}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete removes a user and revokes their sessions.
func (s *UsersService) Delete(ctx context.Context, projectID, userID string) error {
	return s.client.do(ctx, requestOptions{method: http.MethodDelete, path: projectPath(projectID, "/users/"+userID)})
}

// Ban bans a user and revokes their sessions.
func (s *UsersService) Ban(ctx context.Context, projectID, userID, reason string) error {
	body := map[string]string{}
	if reason != "" {
		body["reason"] = reason
	}
	return s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/users/"+userID+"/ban"), body: body})
}

// Unban restores a banned user.
func (s *UsersService) Unban(ctx context.Context, projectID, userID string) error {
	return s.client.do(ctx, requestOptions{method: http.MethodPost, path: projectPath(projectID, "/users/"+userID+"/unban")})
}

// AuthMethods lists the sign-in methods enabled for a project.
func (s *UsersService) AuthMethods(ctx context.Context, projectID string) (*AuthMethodsResponse, error) {
	var out AuthMethodsResponse
	if err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: projectPath(projectID, "/auth-methods"), out: &out}); err != nil {
		return nil, err
	}
	return &out, nil
}
