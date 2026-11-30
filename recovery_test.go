package inthra

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestRecoveryRequestReset(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/project-1/password/forgot" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer inthra_test" {
			t.Errorf("authorization = %q", got)
		}
		var body ForgotPasswordRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body.Email != "user@example.com" {
			t.Errorf("email = %q", body.Email)
		}
		_, _ = w.Write([]byte(`{"message":"if the account exists, a password reset link was sent"}`))
	})

	res, err := client.Recovery.RequestReset(context.Background(), "project-1", ForgotPasswordRequest{Email: "user@example.com"})
	if err != nil {
		t.Fatalf("RequestReset: %v", err)
	}
	if res.Message != "if the account exists, a password reset link was sent" {
		t.Errorf("message = %q", res.Message)
	}
}

func TestRecoveryResetPassword(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/project-1/password/reset" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var body PasswordResetRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Token != "token_123" || body.NewPassword != "NewStrongPass1!" {
			t.Errorf("body = %+v", body)
		}
		_, _ = w.Write([]byte(`{"message":"password updated"}`))
	})

	res, err := client.Recovery.ResetPassword(context.Background(), "project-1", PasswordResetRequest{
		Token: "token_123", NewPassword: "NewStrongPass1!",
	})
	if err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if res.Message != "password updated" {
		t.Errorf("message = %q", res.Message)
	}
}

func TestRecoveryUsesConfiguredProjectAndValidates(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/default-project/password/forgot" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"message":"ok"}`))
	}, WithProjectID("default-project"))

	if _, err := client.Recovery.RequestReset(context.Background(), "", ForgotPasswordRequest{Email: "user@example.com"}); err != nil {
		t.Fatalf("default project: %v", err)
	}
	if _, err := client.Recovery.RequestReset(context.Background(), "", ForgotPasswordRequest{}); err == nil {
		t.Fatal("expected validation error for empty email")
	}
	if _, err := client.Recovery.ResetPassword(context.Background(), "", PasswordResetRequest{}); err == nil {
		t.Fatal("expected validation error for empty token")
	}
	noProject, err := New("inthra_test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noProject.Recovery.RequestReset(context.Background(), "", ForgotPasswordRequest{Email: "a@b.com"}); err == nil {
		t.Fatal("expected error when no project is configured")
	}
}

func TestRecoveryErrorHandling(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid or expired reset token"}`))
	})
	_, err := client.Recovery.ResetPassword(context.Background(), "project-1", PasswordResetRequest{
		Token: "bad", NewPassword: "NewStrongPass1!",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var apiErr *Error
	if !asError(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Message != "invalid or expired reset token" {
		t.Fatalf("error = %v", err)
	}
}
