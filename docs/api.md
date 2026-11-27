# API reference

The SDK exposes four services from `inthra.Client`.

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

## Errors

Non-success responses return `*inthra.Error` with `Status` and `Message`. Helpers: `IsNotFound`, `IsUnauthorized`, `IsRateLimited`.

Full HTTP contracts: https://inthra.dev/docs/api/authentication
