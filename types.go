package inthra

// LoginResponse is returned by successful authentication flows.
type LoginResponse struct {
	AccessToken    string `json:"access_token,omitempty"`
	RefreshToken   string `json:"refresh_token,omitempty"`
	MFARequired    bool   `json:"mfa_required,omitempty"`
	ChallengeToken string `json:"challenge_token,omitempty"`
}

// SignupRequest creates a project end user.
type SignupRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// SignupResponse is the public representation of a created user.
type SignupResponse struct {
	UserID       string `json:"user_id"`
	Username     string `json:"username"`
	Email        string `json:"email"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
	IsOAuth      bool   `json:"is_oauth"`
	IsMFAEnabled bool   `json:"is_mfa_enabled"`
}

// LoginEmailRequest authenticates with email and password.
type LoginEmailRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// LoginUsernameRequest authenticates with username and password.
type LoginUsernameRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// EmailOTPRequest sends a one-time sign-in code to an existing verified user.
type EmailOTPRequest struct {
	Email string `json:"email"`
}

// EmailOTPLoginRequest completes passwordless sign-in for an existing user.
type EmailOTPLoginRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

// MFALoginRequest completes an MFA challenge.
type MFALoginRequest struct {
	ChallengeToken string `json:"challenge_token"`
	Code           string `json:"code"`
}

// VerifyEmailRequest confirms an email address.
type VerifyEmailRequest struct {
	Token  string `json:"token"`
	UserID string `json:"user_id"`
}

// RefreshRequest rotates a refresh token.
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// MessageResponse is the generic response used by email-sending endpoints.
type MessageResponse struct {
	Message string `json:"message"`
}

// ListUsersQuery controls pagination.
type ListUsersQuery struct {
	Limit  int
	Offset int
}

// User is a project-scoped end user.
type User struct {
	ID           string  `json:"id"`
	ProjectID    string  `json:"project_id"`
	Username     string  `json:"username"`
	Email        string  `json:"email"`
	Status       string  `json:"status"`
	CreatedAt    string  `json:"created_at"`
	BannedAt     *string `json:"banned_at"`
	BanReason    *string `json:"ban_reason"`
	IsMFAEnabled bool    `json:"is_mfa_enabled"`
}

// Session is a revocable end-user session.
type Session struct {
	ID         string  `json:"id"`
	UserID     string  `json:"user_id"`
	UserAgent  *string `json:"user_agent"`
	IPAddress  *string `json:"ip_address"`
	CreatedAt  string  `json:"created_at"`
	ExpiresAt  string  `json:"expires_at"`
	LastUsedAt *string `json:"last_used_at"`
}

// AuthMethodsResponse lists enabled sign-in methods.
type AuthMethodsResponse struct {
	Methods []string `json:"methods"`
}

// OAuthExchangeResponse is returned by the OAuth code exchange.
type OAuthExchangeResponse struct {
	AccessToken           string `json:"access_token,omitempty"`
	RefreshToken          string `json:"refresh_token,omitempty"`
	MFARequired           bool   `json:"mfa_required,omitempty"`
	ChallengeToken        string `json:"challenge_token,omitempty"`
	Linked                bool   `json:"linked,omitempty"`
	MFAEnrollmentRequired bool   `json:"mfa_enrollment_required,omitempty"`
	EnrollmentToken       string `json:"enrollment_token,omitempty"`
}

// OAuthMFAEnrollmentRequest starts required TOTP enrollment after OAuth.
type OAuthMFAEnrollmentRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	AccountName     string `json:"account_name"`
}

// OAuthMFAEnrollmentResponse contains TOTP setup details and a verification token.
type OAuthMFAEnrollmentResponse struct {
	Secret            string `json:"secret"`
	OTPAuthURL        string `json:"otpauth_url"`
	VerificationToken string `json:"verification_token"`
}

// OAuthMFAVerifyRequest completes required TOTP enrollment.
type OAuthMFAVerifyRequest struct {
	VerificationToken string `json:"verification_token"`
	Code              string `json:"code"`
}

// ForgotPasswordRequest asks Inthra to email a password reset link.
type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

// PasswordResetRequest consumes the single-use token from the reset link.
type PasswordResetRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

// TemplateReference points at a provider-managed template. Inthra never
// stores templates; the reference and variables are forwarded to the
// configured provider (for example, a Resend template ID).
type TemplateReference struct {
	ID        string         `json:"id"`
	Variables map[string]any `json:"variables,omitempty"`
}

// SendEmailRequest sends one transactional email. Exactly one content mode
// must be set: Template, or Subject with HTML and/or Text.
type SendEmailRequest struct {
	To       []string           `json:"to"`
	Template *TemplateReference `json:"template,omitempty"`
	Subject  string             `json:"subject,omitempty"`
	HTML     string             `json:"html,omitempty"`
	Text     string             `json:"text,omitempty"`
}

// SendEmailResponse reports the provider's message ID when available.
type SendEmailResponse struct {
	MessageID string `json:"message_id"`
}

// EmailPurpose identifies one authentication email that can be customized
// per project.
type EmailPurpose string

const (
	PurposePasswordless      EmailPurpose = "passwordless"
	PurposeEmailOTP          EmailPurpose = "email_otp"
	PurposeEmailVerification EmailPurpose = "email_verification"
	PurposePasswordReset     EmailPurpose = "password_reset"
)

// EmailTemplateMode selects template rendering for one purpose. ModeDefault
// uses the built-in Inthra content.
type EmailTemplateMode string

const (
	ModeDefault  EmailTemplateMode = "default"
	ModeProvider EmailTemplateMode = "provider"
	ModeCustom   EmailTemplateMode = "custom"
)

// EmailTemplateVariable describes one {{variable}} available to a purpose.
type EmailTemplateVariable struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// EmailTemplate is the effective template configuration for one purpose.
type EmailTemplate struct {
	Purpose            EmailPurpose            `json:"purpose"`
	Mode               EmailTemplateMode       `json:"mode"`
	ProviderTemplateID string                  `json:"provider_template_id,omitempty"`
	Subject            string                  `json:"subject,omitempty"`
	HTML               string                  `json:"html_body,omitempty"`
	Text               string                  `json:"text_body,omitempty"`
	HasOverride        bool                    `json:"has_override"`
	ProviderSupported  bool                    `json:"provider_supported"`
	Variables          []EmailTemplateVariable `json:"variables"`
}

// ListEmailTemplatesResponse wraps the per-purpose template list.
type ListEmailTemplatesResponse struct {
	Templates []EmailTemplate `json:"templates"`
}

// EmailTemplateResponse wraps one saved template configuration.
type EmailTemplateResponse struct {
	Template EmailTemplate `json:"template"`
}

// SaveEmailTemplateRequest saves one purpose override. Exactly the fields
// for the selected mode must be set; ModeDefault removes any override.
type SaveEmailTemplateRequest struct {
	Mode               EmailTemplateMode `json:"mode"`
	ProviderTemplateID string            `json:"provider_template_id,omitempty"`
	Subject            string            `json:"subject,omitempty"`
	HTML               string            `json:"html_body,omitempty"`
	Text               string            `json:"text_body,omitempty"`
}
