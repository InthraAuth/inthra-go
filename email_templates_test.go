package inthra

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestEmailTemplatesList(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/projects/project-1/mail/templates" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"templates":[{"purpose":"passwordless","mode":"default","has_override":false,"provider_supported":true,"variables":[{"name":"code","description":"The one-time sign-in code."}]}]}`))
	})

	res, err := client.EmailTemplates.List(context.Background(), "project-1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(res.Templates) != 1 || res.Templates[0].Purpose != PurposePasswordless || res.Templates[0].Mode != ModeDefault {
		t.Fatalf("templates = %+v", res.Templates)
	}
	if len(res.Templates[0].Variables) != 1 || res.Templates[0].Variables[0].Name != "code" {
		t.Fatalf("variables = %+v", res.Templates[0].Variables)
	}
}

func TestEmailTemplatesSaveCustom(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/v1/projects/project-1/mail/templates/passwordless" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var body SaveEmailTemplateRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Mode != ModeCustom || body.Subject != "Code {{code}}" {
			t.Errorf("body = %+v", body)
		}
		_, _ = w.Write([]byte(`{"template":{"purpose":"passwordless","mode":"custom","subject":"Code {{code}}","has_override":true,"provider_supported":false,"variables":[]}}`))
	})

	saved, err := client.EmailTemplates.SaveCustom(context.Background(), "project-1", PurposePasswordless, "Code {{code}}", "<p>{{code}}</p>", "")
	if err != nil {
		t.Fatalf("SaveCustom: %v", err)
	}
	if !saved.HasOverride || saved.Mode != ModeCustom {
		t.Fatalf("saved = %+v", saved)
	}
}

func TestEmailTemplatesSaveProviderAndDelete(t *testing.T) {
	var calls []string
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPut {
			var body SaveEmailTemplateRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Mode != ModeProvider || body.ProviderTemplateID != "tpl_access" {
				t.Errorf("body = %+v", body)
			}
			_, _ = w.Write([]byte(`{"template":{"purpose":"email_otp","mode":"provider","provider_template_id":"tpl_access","has_override":true,"provider_supported":true,"variables":[]}}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	if _, err := client.EmailTemplates.SaveProviderTemplate(context.Background(), "project-1", PurposeEmailOTP, "tpl_access"); err != nil {
		t.Fatalf("SaveProviderTemplate: %v", err)
	}
	if err := client.EmailTemplates.Delete(context.Background(), "project-1", PurposeEmailOTP); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := []string{
		"PUT /v1/projects/project-1/mail/templates/email_otp",
		"DELETE /v1/projects/project-1/mail/templates/email_otp",
	}
	if len(calls) != len(want) {
		t.Fatalf("calls = %v", calls)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("call %d = %s, want %s", i, calls[i], want[i])
		}
	}
}

func TestEmailTemplatesValidation(t *testing.T) {
	client := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("server must not be called for client-side validation failures")
	})
	if _, err := client.EmailTemplates.Save(context.Background(), "project-1", PurposePasswordless, SaveEmailTemplateRequest{Mode: ModeCustom}); err == nil {
		t.Fatal("custom without subject/content: expected error")
	}
	if _, err := client.EmailTemplates.Save(context.Background(), "project-1", PurposePasswordless, SaveEmailTemplateRequest{Mode: ModeProvider}); err == nil {
		t.Fatal("provider without template ID: expected error")
	}
	if _, err := client.EmailTemplates.Save(context.Background(), "project-1", PurposePasswordless, SaveEmailTemplateRequest{Mode: "bogus"}); err == nil {
		t.Fatal("unknown mode: expected error")
	}
}
