# inthra-go

Go SDK for the Inthra public project API.

The client covers endpoints that accept a project API key. Dashboard and account endpoints that use browser cookies are intentionally not included.

## Install

```bash
go get github.com/InthraAuth/inthra-go@v0.3.0
```

## Usage

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/InthraAuth/inthra-go"
)

func main() {
	client, err := inthra.New(
		os.Getenv("INTHRA_PROJECT_CREDENTIAL"),
		inthra.WithBaseURL("https://inthra.dev/api"),
		inthra.WithProjectID(os.Getenv("INTHRA_PROJECT_ID")),
	)
	if err != nil {
		panic(err)
	}

	methods, err := client.Auth.AuthMethods(context.Background(), os.Getenv("INTHRA_PROJECT_ID"))
	if err != nil {
		panic(err)
	}
	fmt.Println(methods.Methods)
}
```

### Password recovery

```go
// Step 1: your app calls this when a customer asks to reset their password.
_, err = client.Recovery.RequestReset(ctx, projectID, inthra.ForgotPasswordRequest{
	Email: "customer@example.com",
})

// Step 2: your reset page reads the token from the emailed link and calls:
_, err = client.Recovery.ResetPassword(ctx, projectID, inthra.PasswordResetRequest{
	Token:       tokenFromLink,
	NewPassword: newPassword,
})
```

### Transactional email

Create the API key with the `email.send` scope in the dashboard. The provider
and sender come from the project's email configuration.

```go
// Provider-managed template (e.g. a Resend template ID):
_, err = client.Email.SendTemplate(ctx, projectID,
	[]string{"customer@example.com"}, "tpl_welcome", map[string]any{"name": "Ada"})

// Raw content (no template):
_, err = client.Email.SendRaw(ctx, projectID,
	[]string{"customer@example.com"}, "Hello", "<b>Hello</b>", "Hello")
```

### Authentication email templates

Create the API key with the `email.templates` scope in the dashboard to
manage per-purpose authentication email overrides programmatically. Without
an override, Inthra sends its built-in email.

```go
// Provider-managed template (Resend template ID, managed in Resend):
_, err = client.EmailTemplates.SaveProviderTemplate(ctx, projectID,
	inthra.PurposePasswordless, "tpl_access_code")

// Custom content with {{variable}} placeholders:
_, err = client.EmailTemplates.SaveCustom(ctx, projectID,
	inthra.PurposePasswordless, "Your code is {{code}}",
	"<p>Your code is <strong>{{code}}</strong> and expires in {{expires_in_minutes}} minutes.</p>", "")

// Back to the built-in email:
err = client.EmailTemplates.Delete(ctx, projectID, inthra.PurposePasswordless)
```

Keep API keys in server-side environments. Never ship them in client applications.

See [docs/api.md](docs/api.md) for the full service reference.
