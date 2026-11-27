package inthra

import (
	"context"
	"net/http"
	"testing"
)

func TestUsersAndSessions(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/projects/project-1/users":
			_, _ = w.Write([]byte(`[{"id":"user-1","project_id":"project-1","username":"ada","email":"ada@example.com","status":"active","created_at":"2026-01-01T00:00:00Z","is_mfa_enabled":false}]`))
		case "/v1/projects/project-1/users/user-1":
			_, _ = w.Write([]byte(`{"id":"user-1","project_id":"project-1","username":"ada","email":"ada@example.com","status":"active","created_at":"2026-01-01T00:00:00Z","is_mfa_enabled":false}`))
		case "/v1/projects/project-1/sessions":
			_, _ = w.Write([]byte(`[{"id":"session-1","user_id":"user-1","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-08T00:00:00Z"}]`))
		case "/v1/projects/project-1/sessions/session-1":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("path = %q", r.URL.Path)
		}
	})

	users, err := client.Users.List(context.Background(), "project-1", ListUsersQuery{Limit: 20})
	if err != nil || len(users) != 1 {
		t.Fatalf("users = %+v err = %v", users, err)
	}
	user, err := client.Users.Get(context.Background(), "project-1", "user-1")
	if err != nil || user.Username != "ada" {
		t.Fatalf("user = %+v err = %v", user, err)
	}
	sessions, err := client.Sessions.ListProject(context.Background(), "project-1")
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %+v err = %v", sessions, err)
	}
	if err := client.Sessions.Revoke(context.Background(), "project-1", "session-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
}

func TestOAuthFlow(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/oauth/exchange" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mfa_enrollment_required":true,"enrollment_token":"enroll"}`))
	})
	result, err := client.OAuth.Exchange(context.Background(), "code")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !result.MFAEnrollmentRequired || result.EnrollmentToken != "enroll" {
		t.Fatalf("result = %+v", result)
	}
	url := client.OAuth.AuthorizationURL("project-1", "google", "https://app.example.com/callback")
	if url == "" {
		t.Fatal("empty authorization URL")
	}
}
