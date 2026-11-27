package inthra

import (
	"context"
	"net/http"
	"testing"
)

func TestLoginWithEmail(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/project-1/login" {
			t.Fatalf("request = %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access","refresh_token":"refresh"}`))
	})
	result, err := client.Auth.LoginWithEmail(context.Background(), "project-1", LoginEmailRequest{Email: "user@example.com", Password: "pw"})
	if err != nil {
		t.Fatalf("LoginWithEmail: %v", err)
	}
	if result.AccessToken != "access" || result.RefreshToken != "refresh" {
		t.Fatalf("result = %+v", result)
	}
}

func TestLoginReturnsMFAChallenge(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mfa_required":true,"challenge_token":"challenge"}`))
	})
	result, err := client.Auth.LoginWithEmail(context.Background(), "project-1", LoginEmailRequest{Email: "user@example.com", Password: "pw"})
	if err != nil {
		t.Fatalf("LoginWithEmail: %v", err)
	}
	if !result.MFARequired || result.ChallengeToken != "challenge" {
		t.Fatalf("result = %+v", result)
	}
}

func TestCompleteMFA(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/project-1/login/mfa" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"access","refresh_token":"refresh"}`))
	})
	result, err := client.Auth.CompleteMFA(context.Background(), "project-1", MFALoginRequest{ChallengeToken: "challenge", Code: "123456"})
	if err != nil {
		t.Fatalf("CompleteMFA: %v", err)
	}
	if result.AccessToken != "access" {
		t.Fatalf("result = %+v", result)
	}
}
