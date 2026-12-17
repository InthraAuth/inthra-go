# API reference

The SDK exposes eight services from `inthra.Client`.

## `client.Auth`

| Method | Description |
| --- | --- |
| `Signup(ctx, projectID, req)` | Creates a project end user. |
| `LoginWithEmail(ctx, projectID, req)` | Logs in with email and password. |
| `LoginWithUsername(ctx, projectID, req)` | Logs in with username and password. |
| `RequestEmailOTP(ctx, projectID, req)` | Sends an OTP to an existing verified user. |
| `LoginWithEmailOTP(ctx, projectID, req)` | Completes existing-user OTP login. |
| `CompleteMFA(ctx, projectID, req)` | Completes an MFA challenge. |
| `VerifyEmail(ctx, projectID, req)` | Verifies an email address. |
| `Refresh(ctx, req)` | Rotates a refresh token. |
| `AuthMethods(ctx, projectID)` | Lists enabled sign-in methods. |

## `client.Passwordless`

Requires `WithProjectID`.

| Method | Description |
| --- | --- |
| `RequestPasswordlessCode(ctx, email)` | Sends a one-time customer access code. |
| `VerifyPasswordlessCode(ctx, email, code)` | Verifies the code, resolves or creates the user, and returns the standard login response. |

If the response has `MFARequired`, call `client.Auth.CompleteMFA`.

## `client.Recovery`

Project ID is optional when the client was created with `WithProjectID`.

| Method | Description |
| --- | --- |
| `RequestReset(ctx, projectID, req)` | Emails a single-use reset link. The response never reveals whether the account exists. |
| `ResetPassword(ctx, projectID, req)` | Consumes the token from the link, sets the new password and revokes all sessions. Does not sign the user in. |

Your frontend owns the reset page: it reads `token` and `project_id` from the
link and calls `ResetPassword`.

## `client.Email`

Requires an API key created with the `email.send` scope. Templates are managed
in the provider (for example Resend), not in Inthra.

| Method | Description |
| --- | --- |
| `Send(ctx, projectID, req)` | Sends either a provider-managed template or raw subject/content. |
| `SendTemplate(ctx, projectID, to, templateID, variables)` | Template-mode convenience wrapper. |
| `SendRaw(ctx, projectID, to, subject, html, text)` | Raw-content convenience wrapper. |

## `client.EmailTemplates`

Requires an API key created with the `email.templates` scope (or a dashboard
account session with `project.write`). Manages per-purpose authentication
email overrides: `passwordless`, `email_otp`, `email_verification`,
`password_reset`. Provider-managed templates are referenced by ID only and
managed in the provider (for example Resend); Inthra never stores them.

| Method | Description |
| --- | --- |
| `List(ctx, projectID)` | Lists effective template configuration for every purpose. |
| `Save(ctx, projectID, purpose, req)` | Saves one override (`ModeDefault` removes it). |
| `SaveProviderTemplate(ctx, projectID, purpose, templateID)` | Provider-mode convenience wrapper (Resend only). |
| `SaveCustom(ctx, projectID, purpose, subject, html, text)` | Custom-content convenience wrapper. |
| `Delete(ctx, projectID, purpose)` | Resets one purpose to the built-in default. |

## `client.Users`

| Method | Description |
| --- | --- |
| `List(ctx, projectID, query)` | Lists project users. |
| `Get(ctx, projectID, userID)` | Gets one user. |
| `Delete(ctx, projectID, userID)` | Deletes a user. |
| `Ban(ctx, projectID, userID, reason)` | Bans a user. |
| `Unban(ctx, projectID, userID)` | Restores a banned user. |
| `AuthMethods(ctx, projectID)` | Lists enabled sign-in methods. |

## `client.Sessions`

| Method | Description |
| --- | --- |
| `ListProject(ctx, projectID)` | Lists active project sessions. |
| `ListUser(ctx, projectID, userID)` | Lists sessions for one user. |
| `Revoke(ctx, projectID, sessionID)` | Revokes one session. |
| `RevokeAllForUser(ctx, projectID, userID)` | Revokes all sessions for one user. |

## `client.OAuth`

| Method | Description |
| --- | --- |
| `Exchange(ctx, code)` | Exchanges a one-time `inthra_code`. |
| `StartRequiredMFAEnrollment(ctx, req)` | Starts required TOTP enrollment. |
| `CompleteRequiredMFAEnrollment(ctx, req)` | Completes enrollment and receives a session. |
| `AuthorizationURL(projectID, provider, redirectURI)` | Builds the browser redirect URL. |

## `client.Tokens`

Verifies end-user access tokens locally with the published JWKS document.
`Verify` uses the client's default project (`WithProjectID`).

| Method | Description |
| --- | --- |
| `Verify(ctx, token)` | Verifies the token for the default project and returns `*AccessTokenClaims`. |
| `VerifyForProject(ctx, token, projectID)` | Verifies the token for an explicit project id. |
| `VerifyAgent(ctx, token, resourceURI)` | Verifies an agent access token for a protected resource and returns `*AgentAccessTokenClaims`. |

Checks: `alg` is `RS256`, `typ` is `at+jwt`, `kid` matches a published key,
`iss` equals the configured issuer, `aud` equals the project id,
`token_use` is `access`, `exp` is in the future and `iat` is not, with 60
seconds of clock skew. An unknown `kid` triggers one rate-limited refetch, so
key rotation needs no configuration. Tokens are capped at 8 KiB.

Options: `WithIssuer` (default `inthra.dev`), `WithAgentIssuer` (default: the
origin of the API base URL) and `WithJWKSURL` (default
`<baseURL>/.well-known/jwks.json`).

`VerifyAgent` additionally requires `typ=at+jwt`, `token_use=agent_access`,
exactly one audience equal to `resourceURI`, and the `client_id`, `scope`,
`grant_id` and `project_id` binding claims. Agent tokens and ordinary user
access tokens are mutually rejected.

## Errors

Non-success responses return `*inthra.Error` with `Status` and `Message`. Helpers: `IsNotFound`, `IsUnauthorized`, `IsRateLimited`.

Failed token verification returns `*inthra.TokenVerificationError`.

Full HTTP contracts: https://inthra.dev/docs/api/authentication
