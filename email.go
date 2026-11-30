package inthra

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// EmailService sends transactional email through the project's configured
// provider. Provider credentials never pass through the SDK.
type EmailService struct {
	client *Client
}

// Send sends a transactional email using either a provider-managed template
// or raw subject/content. The API key must have been created with the
// email.send scope.
func (s *EmailService) Send(ctx context.Context, projectID string, req SendEmailRequest) (*SendEmailResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	pid, err := s.client.resolveProjectID(projectID)
	if err != nil {
		return nil, err
	}
	var out SendEmailResponse
	err = s.client.do(ctx, requestOptions{
		method: http.MethodPost,
		path:   projectPath(pid, "/email/send"),
		body:   req,
		out:    &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// SendTemplate is a convenience wrapper for template mode.
func (s *EmailService) SendTemplate(ctx context.Context, projectID string, to []string, templateID string, variables map[string]any) (*SendEmailResponse, error) {
	return s.Send(ctx, projectID, SendEmailRequest{
		To:       to,
		Template: &TemplateReference{ID: templateID, Variables: variables},
	})
}

// SendRaw is a convenience wrapper for raw content mode. html and text may
// both be provided; at least one must be non-empty.
func (s *EmailService) SendRaw(ctx context.Context, projectID string, to []string, subject, html, text string) (*SendEmailResponse, error) {
	return s.Send(ctx, projectID, SendEmailRequest{
		To:      to,
		Subject: subject,
		HTML:    html,
		Text:    text,
	})
}

func (r SendEmailRequest) validate() error {
	if len(r.To) == 0 {
		return fmt.Errorf("inthra: at least one recipient is required")
	}
	for _, to := range r.To {
		if strings.TrimSpace(to) == "" {
			return fmt.Errorf("inthra: recipient address cannot be empty")
		}
	}
	hasTemplate := r.Template != nil
	hasRaw := r.Subject != "" || r.HTML != "" || r.Text != ""
	if hasTemplate == hasRaw {
		return fmt.Errorf("inthra: provide either a template or subject and content, not both")
	}
	if hasTemplate {
		if strings.TrimSpace(r.Template.ID) == "" {
			return fmt.Errorf("inthra: template ID is required")
		}
		return nil
	}
	if strings.TrimSpace(r.Subject) == "" {
		return fmt.Errorf("inthra: subject is required without a template")
	}
	if r.HTML == "" && r.Text == "" {
		return fmt.Errorf("inthra: html or text content is required")
	}
	return nil
}
