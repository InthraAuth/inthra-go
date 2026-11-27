package inthra

import (
	"context"
	"net/http"
	"testing"
)

func TestPasswordlessFlow(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/project-1/passwordless/request-code":
			if r.Method != http.MethodPost {
				t.Fatalf("method = %s", r.Method)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"message":"sent"}`))
		case "/v1/projects/project-1/passwordless/verify-code":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"access","refresh_token":"refresh"}`))
		default:
			t.Fatalf("path = %q", r.URL.Path)
		}
	}, WithProjectID("project-1"))

	if _, err := client.Passwordless.RequestPasswordlessCode(context.Background(), "customer@example.com"); err != nil {
		t.Fatalf("request code: %v", err)
	}
	result, err := client.Passwordless.VerifyPasswordlessCode(context.Background(), "customer@example.com", "123456")
	if err != nil {
		t.Fatalf("verify code: %v", err)
	}
	if result.AccessToken != "access" || result.RefreshToken != "refresh" {
		t.Fatalf("result = %+v", result)
	}
}

func TestPasswordlessRequiresProjectID(t *testing.T) {
	client := testClient(t, func(http.ResponseWriter, *http.Request) {})
	if _, err := client.Passwordless.RequestPasswordlessCode(context.Background(), "customer@example.com"); err == nil {
		t.Fatal("expected project ID error")
	}
}
