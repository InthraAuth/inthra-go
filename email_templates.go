package inthra

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// EmailTemplatesService manages per-purpose authentication email template
// overrides for a project. The API key must have been created with the
// email.templates scope. Provider-managed templates are referenced by ID
// only; Inthra never stores or renders provider template contents.
type EmailTemplatesService struct {
	client *Client
}

func (s *EmailTemplatesService) templatesPath(projectID string, purpose EmailPurpose) (string, error) {
	pid, err := s.client.resolveProjectID(projectID)
	if err != nil {
		return "", err
	}
	path := projectPath(pid, "/mail/templates")
	if purpose != "" {
		path += "/" + string(purpose)
	}
	return path, nil
}

// List returns the effective template configuration for every purpose.
// Purposes without an override report ModeDefault.
func (s *EmailTemplatesService) List(ctx context.Context, projectID string) (*ListEmailTemplatesResponse, error) {
	path, err := s.templatesPath(projectID, "")
	if err != nil {
		return nil, err
	}
	var out ListEmailTemplatesResponse
	if err := s.client.do(ctx, requestOptions{method: http.MethodGet, path: path, out: &out}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Save stores one purpose override. ModeDefault removes any existing
// override and restores the built-in Inthra content.
func (s *EmailTemplatesService) Save(ctx context.Context, projectID string, purpose EmailPurpose, req SaveEmailTemplateRequest) (*EmailTemplate, error) {
	if strings.TrimSpace(string(purpose)) == "" {
		return nil, fmt.Errorf("inthra: email purpose is required")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	path, err := s.templatesPath(projectID, purpose)
	if err != nil {
		return nil, err
	}
	var out EmailTemplateResponse
	if err := s.client.do(ctx, requestOptions{method: http.MethodPut, path: path, body: req, out: &out}); err != nil {
		return nil, err
	}
	return &out.Template, nil
}

// Delete removes one purpose override, restoring the built-in content.
func (s *EmailTemplatesService) Delete(ctx context.Context, projectID string, purpose EmailPurpose) error {
	if strings.TrimSpace(string(purpose)) == "" {
		return fmt.Errorf("inthra: email purpose is required")
	}
	path, err := s.templatesPath(projectID, purpose)
	if err != nil {
		return err
	}
	return s.client.do(ctx, requestOptions{method: http.MethodDelete, path: path})
}

// SaveProviderTemplate is a convenience wrapper for provider mode. The
// template itself is managed in the provider (for example Resend).
func (s *EmailTemplatesService) SaveProviderTemplate(ctx context.Context, projectID string, purpose EmailPurpose, templateID string) (*EmailTemplate, error) {
	return s.Save(ctx, projectID, purpose, SaveEmailTemplateRequest{
		Mode:               ModeProvider,
		ProviderTemplateID: templateID,
	})
}

// SaveCustom is a convenience wrapper for custom content mode.
func (s *EmailTemplatesService) SaveCustom(ctx context.Context, projectID string, purpose EmailPurpose, subject, html, text string) (*EmailTemplate, error) {
	return s.Save(ctx, projectID, purpose, SaveEmailTemplateRequest{
		Mode:    ModeCustom,
		Subject: subject,
		HTML:    html,
		Text:    text,
	})
}

func (r SaveEmailTemplateRequest) validate() error {
	switch r.Mode {
	case ModeDefault:
		return nil
	case ModeProvider:
		if strings.TrimSpace(r.ProviderTemplateID) == "" {
			return fmt.Errorf("inthra: provider template ID is required in provider mode")
		}
		return nil
	case ModeCustom:
		if strings.TrimSpace(r.Subject) == "" {
			return fmt.Errorf("inthra: subject is required in custom mode")
		}
		if r.HTML == "" && r.Text == "" {
			return fmt.Errorf("inthra: html or text content is required in custom mode")
		}
		return nil
	default:
		return fmt.Errorf("inthra: mode must be default, provider, or custom")
	}
}
