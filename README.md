# inthra-go

Go SDK for the Inthra public project API.

The client covers endpoints that accept a project API key. Dashboard and account endpoints that use browser cookies are intentionally not included.

## Install

```bash
go get github.com/InthraAuth/inthra-go@v0.5.0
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

### Verifying access tokens

End-user access tokens are RS256 JWTs, so your service can verify them locally
instead of calling Inthra on every request.

```go
session, err := client.Auth.LoginWithEmail(ctx, projectID, inthra.LoginEmailRequest{
	Email:    "customer@example.com",
	Password: password,
})
if err != nil {
	return err
}
if session.AccessToken == "" {
	return errors.New("MFA challenge returned")
}

claims, err := client.Tokens.Verify(ctx, session.AccessToken)
if err != nil {
	var verificationErr *inthra.TokenVerificationError
	if errors.As(err, &verificationErr) {
		return err // not a valid Inthra access token
	}
	return err
}
fmt.Println(claims.Subject, claims.Audience)
```

`Verify` fetches the JWKS document, caches it for the advertised `max-age`,
and refetches once when it sees an unknown `kid`. It enforces RS256, `typ` of
`at+jwt`, `token_use=access`, the configured issuer, the project id as `aud`,
`exp` and `iat` with a 60 second clock skew, and an 8 KiB size cap. Use
`VerifyForProject(ctx, token, projectID)` to check a project other than the
default.

| Option | Description |
| --- | --- |
| `WithIssuer(issuer)` | Expected `iss` claim. Defaults to `inthra.dev`. |
| `WithJWKSURL(url)` | Explicit JWKS URL. Defaults to `<baseURL>/.well-known/jwks.json`. |

Local verification proves the signature and lifetime, not revocation. See
[Token verification](https://inthra.dev/en/docs/concepts/token-verification).

### Verifying agent access tokens

When your service is an OAuth protected resource (an MCP server, for example),
agents present tokens issued by Inthra's Agent Authorization flow. Verify them
with the same cached key set:

```go
claims, err := client.Tokens.VerifyAgent(ctx, accessToken, "https://booking.example.com/mcp")
if err != nil {
	var verificationErr *inthra.TokenVerificationError
	if errors.As(err, &verificationErr) {
		return err // not a valid agent token for this resource
	}
	return err
}
fmt.Println(claims.ClientID, claims.Scopes)
```

`VerifyAgent` enforces `RS256`, `typ=at+jwt`, `token_use=agent_access`, the
authorization-server issuer, exactly one audience equal to your resource URI,
`exp`/`iat` with 60 seconds of clock skew, and the binding claims (`client_id`,
`scope`, `grant_id`, `project_id`). User access tokens fail here and agent
tokens fail `Verify`/`VerifyForProject`, so the two kinds never cross.

`WithAgentIssuer(issuer)` overrides the expected issuer; the default is the
origin of the API base URL (`https://inthra.dev` for the hosted API).

See [docs/api.md](docs/api.md) for the full service reference.
