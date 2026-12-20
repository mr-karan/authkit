# Passwords, invitations and email

[Cookbook](README.md) · [Working demo](../../examples/accounts) · [Operations](operations.md)

## Set passwords without mail

With `Passwords: true` and no `Mailer`, administrators manage passwords. `CreateLocal(ctx, username, email, role, password)` adds an active account and returns its ID. `SetPassword(ctx, id, password)` replaces a local password without the old one, cancels outstanding links and ends every session of the account. Both apply the policy below and return `account.ErrPassword` when it fails. Call them only from privileged code, such as [accountcli](../../accountcli). People change their own password at `/auth/change`. The invitation, forgot and reset forms need a mailer.

## Connect an SMTP relay

Use [accountmail](../../accountmail/smtp.go) for plain-text delivery. Load credentials from your application's secret source and pass the sender to `account.Config.Mailer` along with `Passwords: true`. This example uses port 587 and mandatory STARTTLS.

```go
sender, err := accountmail.NewSMTP(
    "smtp.example.org:587", "accounts@example.org", username, password, false,
)
if err != nil {
    return err
}
```

For implicit TLS, typically on port 465, set the final argument to `true`. Both modes check the server certificate and require TLS 1.2 or newer. The adapter uses [go-smtp](https://pkg.go.dev/github.com/emersion/go-smtp) with SASL PLAIN over TLS when both credentials are supplied. Only omit both for a relay that authenticates the application another way. Delivery has a 15-second deadline. Relay acceptance does not guarantee mailbox delivery.

To use a transactional provider, implement `Send(context.Context, account.Message) error`. Send `To`, `Subject` and `Body` to one recipient. Use a concurrency-safe client. Honor cancellation. Disable click tracking, link rewriting and email previews that expose credentials. Never log the message or put it into analytics. The built-in sender has no tracking pixels or external assets.

## Choose a login policy

Usernames are trimmed and lowercased. Use 1–63 ASCII letters, digits, dots, underscores or hyphens with an alphanumeric first character. The account service treats the full email address as case-insensitive and requires a bare ASCII mailbox. Check that this matches your directory before importing identities.

The [password implementation](../../account/password.go) accepts valid UTF-8 with at least 15 code points and at most 1,024 bytes. Spaces are significant. The built-in policy does not check breached-password lists. Supply `Config.RejectPassword` with a fast local lookup for common, compromised and service-specific values. A true result rejects the proposed password. Keep plaintext out of logs and remote checks. See [NIST password guidance](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver).

Passwords use [Argon2id](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id) with 64 MiB, three iterations, parallelism two, a 16-byte random salt and a 32-byte key. Unknown or inactive accounts use a dummy comparison. There are two concurrent hashing slots per service. Budget memory for both. This schema only accepts the current hash format and parameters. Existing bcrypt hashes need a separately planned transition.

## Use the forms or supply your own

Mount `accounts.Routes()` at `/auth/`. Each form has a GET page. POST from the same origin using `application/x-www-form-urlencoded`. Put fields in the body once, with no query parameters. Maximum body size is 8 KiB.

| Action | POST path | Fields | Success |
| --- | --- | --- | --- |
| Send invitation | App route using `InviteHandler("viewer")` | `username`, `email` | 201 after relay acceptance |
| Choose initial password | `/auth/invite` | `token`, `password` | 303 to login |
| Sign in | `/auth/login` | `username`, `password`, optional `next` | 303 to the checked `next`, else `Fallback` |
| Request reset | `/auth/forgot` | `email` | 202 with generic message |
| Redeem reset | `/auth/reset` | `token`, `password` | 303 to login |
| Change own password | `/auth/change` | `old`, `password` | 303 to login |
| Sign out | `/auth/logout` | None | 303 to `AfterLogout` |

The built-in forms are intentionally small. To use your own templates, set `Config.Render`. It receives an `account.Page` for every form, form result and refusal, and keeps the routes, checks and redirects above. See [password and OIDC on one account store](README.md#password-and-oidc-on-one-account-store). You can also call `SignInPassword`, `RequestReset`, `AcceptInvite`, `ResetPassword`, `ChangePassword` and `Logout` from your own handlers. Then wrap them in `accounts.Protect` and implement the same rate, input-size and authorization checks. Check any destination with `login.ReturnPath`.

## How links work

1. `Invite` creates a pending account or rotates an existing pending invitation for the same username, email and role. The link lasts seven days. The app selects who can grant each role. Keep direct calls to `Invite` privileged.
2. `RequestReset` schedules work before account lookup. The public response stays the same for unknown, disabled, pending, OIDC-only and eligible addresses. Eligible accounts have a five-minute cooldown. The newest issued reset link replaces the previous link and lasts 30 minutes. See the [OWASP recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
3. The mail body carries a random 256-bit secret in the URL fragment. The database stores its SHA-256 digest and purpose. Opening a link in a mail scanner does not redeem it. The form script removes the fragment from browser history. Keep these pages free of third-party scripts. A client that strips fragments or disables JavaScript cannot use the built-in form.
4. A successful POST consumes the matching unexpired link and writes the password in one conditional update. Resets and password changes invalidate all sessions and schedule a confirmation email. Both require a fresh login. A failed password policy check leaves the link valid. Reopen the original message if the form was closed.

## Delivery failures

Invitations send synchronously. Retry `Invite` with identical arguments after correcting a relay problem. Recovery and password-change messages use a bounded in-memory queue. Pass `OnError` to count operational failures. A failed link delivery triggers a best-effort conditional invalidation of that exact link. The reset cooldown still applies. Password changes remain effective if a confirmation email fails.

No mailbox is guaranteed delivery across restarts. If you require durable recovery requests or transactional audit records, design that flow with your persistent job system before deploying. Do not store raw reset URLs in ordinary job logs.
