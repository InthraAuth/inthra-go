package inthra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testClient(t *testing.T, handler http.HandlerFunc, opts ...Option) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := New("inthra_test", append([]Option{WithBaseURL(server.URL)}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

func TestNewRequiresAPIKey(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Fatal("expected error for empty API key")
	}
}

func TestClientSendsAPIKey(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer inthra_test" {
			t.Errorf("Authorization = %q", got)
		}
		if r.URL.Path != "/v1/projects/project-1/auth-methods" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"methods":["email_password"]}`))
	})
	result, err := client.Auth.AuthMethods(context.Background(), "project-1")
	if err != nil {
		t.Fatalf("AuthMethods: %v", err)
	}
	if len(result.Methods) != 1 || result.Methods[0] != "email_password" {
		t.Fatalf("methods = %+v", result.Methods)
	}
}

func TestClientMapsAPIError(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
	})
	_, err := client.Auth.AuthMethods(context.Background(), "project-1")
	var apiErr *Error
	if !asError(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Message != "invalid api key" {
		t.Fatalf("err = %v", err)
	}
	if !IsUnauthorized(err) {
		t.Fatal("expected IsUnauthorized")
	}
}

func asError(err error, target **Error) bool {
	for err != nil {
		if e, ok := err.(*Error); ok {
			*target = e
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
