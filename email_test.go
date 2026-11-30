package inthra

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestEmailSendTemplate(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/project-1/email/send" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var body SendEmailRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Template == nil || body.Template.ID != "tpl_welcome" || body.Template.Variables["name"] != "Ada" {
			t.Errorf("template = %+v", body.Template)
		}
		if body.Subject != "" || len(body.To) != 1 || body.To[0] != "outside@example.com" {
			t.Errorf("body = %+v", body)
		}
		_, _ = w.Write([]byte(`{"message_id":"msg_123"}`))
	})

	res, err := client.Email.SendTemplate(context.Background(), "project-1",
		[]string{"outside@example.com"}, "tpl_welcome", map[string]any{"name": "Ada"})
	if err != nil {
		t.Fatalf("SendTemplate: %v", err)
	}
	if res.MessageID != "msg_123" {
		t.Errorf("message id = %q", res.MessageID)
	}
}

func TestEmailSendRaw(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body SendEmailRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Subject != "Hello" || body.HTML != "<b>Hello</b>" || body.Text != "Hello" || body.Template != nil {
			t.Errorf("body = %+v", body)
		}
		_, _ = w.Write([]byte(`{"message_id":"msg_456"}`))
	})

	res, err := client.Email.SendRaw(context.Background(), "project-1",
		[]string{"outside@example.com"}, "Hello", "<b>Hello</b>", "Hello")
	if err != nil {
		t.Fatalf("SendRaw: %v", err)
	}
	if res.MessageID != "msg_456" {
		t.Errorf("message id = %q", res.MessageID)
	}
}

func TestEmailValidation(t *testing.T) {
	client, err := New("inthra_test")
	if err != nil {
		t.Fatal(err)
	}
	cases := []SendEmailRequest{
		{To: []string{"a@example.com"}},
		{Subject: "x", Text: "y"},
		{To: []string{"a@example.com"}, Template: &TemplateReference{ID: "tpl"}, Subject: "x"},
		{To: []string{"a@example.com"}, Template: &TemplateReference{}},
		{To: []string{"a@example.com"}, Subject: "x"},
	}
	for i, req := range cases {
		if _, err := client.Email.Send(context.Background(), "project-1", req); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestEmailErrorHandling(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	})
	_, err := client.Email.Send(context.Background(), "project-1", SendEmailRequest{
		To: []string{"a@example.com"}, Subject: "x", Text: "y",
	})
	var apiErr *Error
	if !asError(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("error = %v", err)
	}
}
