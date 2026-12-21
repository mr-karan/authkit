# Passwords, invitations and email

[Cookbook](README.md) · [Working demo](../../examples/accounts) · [Operations](operations.md)

## Set passwords without mail

With `Passwords: true` and no `Mailer`, administrators manage passwords. `CreateLocal(ctx, username, email, role, password)` adds an active account and returns its ID. `SetPassword(ctx, id, password)` replaces a local password without the old one. It cancels outstanding links and ends every session of the account. Both apply the policy below and return `account.ErrPassword` when it fails. Call them only from privileged code, such as [accountcli](../../accountcli). People change their own password at `/auth/change`. The invitation, forgot, and reset forms need a mailer.

## Connect an SMTP relay

Use [accountmail](../../accountmail/smtp.go) for plain-text delivery. Load credentials from your application's secret source. Pass the sender to `account.Config.Mailer` together with `Passwords: true`. This example uses port 587 and mandatory STARTTLS.

```go
sender, err := accountmail.NewSMTP(accountmail.SMTPConfig{
	Addr:     "smtp.example.org:587",
	From:     "accounts@example.org",
	Username: username,
	Password: password,
})
if err != nil {
	return err
}
```

For implicit TLS, usually on port 465, set `ImplicitTLS: true`. Both modes check the server certificate and require TLS 1.2 or newer. The adapter uses [go-smtp](https://pkg.go.dev/github.com/emersion/go-smtp) with SASL PLAIN over TLS when you supply both credentials. Omit both only for a relay that authenticates the application another way. `Timeout` defaults to 15 seconds. `RootCAs` supplies custom trust roots, and `Now` sets the clock for the `Date` header. Relay acceptance does not guarantee delivery to the mailbox.

`SMTP.Send` returns errors that wrap `account.ErrDelivery` and never contain relay text. When the context ends first, the error also wraps `ctx.Err()`, so `errors.Is(err, context.DeadlineExceeded)` tells a timeout apart from a relay failure.

To use a transactional provider, implement `Send(context.Context, account.Message) error`. Send `To`, `Subject`, and `Body` to one recipient. Use a concurrency-safe client. Return `ctx.Err()` when the context ends. Turn off click tracking, link rewriting, and email previews that expose credentials. Never log the message or put it into analytics. The built-in sender adds no tracking pixels or external assets.

## Choose a login policy

Usernames are trimmed and lowercased. A username has 1 to 63 ASCII letters, digits, dots, underscores, or hyphens, and starts with a letter or digit. The account service compares the full email address without regard to case and requires a bare ASCII mailbox. Check that these rules match your directory before you import identities.

The [password policy](../../account/password.go) accepts valid UTF-8 with at least `MinPasswordLength` code points and at most 1,024 bytes. The default minimum is 15 and the floor is 8. Spaces count. The built-in policy does not check breached-password lists. Set `Config.RejectPassword` to a fast local lookup for common, compromised, and service-specific values. A true result rejects the proposed password. Keep plaintext out of logs and remote checks. See [NIST password guidance](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver).

## Tune password hashing

Passwords default to [Argon2id](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id) from `golang.org/x/crypto/argon2`. The defaults are 64 MiB of memory, three iterations, parallelism two, a 16-byte random salt, and a 32-byte key. Change them with `account.NewArgon2id(account.Argon2idConfig{...})` and pass the result as `Config.Hasher`. Any `account.PasswordHasher` works in its place.

| `Argon2idConfig` field | Default | Effect |
| --- | --- | --- |
| `Memory`, `Iterations`, `Parallelism` | 64 MiB, 3, 2 | Cost of new hashes. |
| `MaxMemory`, `MaxIterations`, `MaxParallelism` | `Memory`, `max(4*Iterations, 16)`, `max(4*Parallelism, 16)` | Highest cost accepted when an existing hash is verified. Raise them before you raise the cost, for a rolling upgrade. |
| `MaxConcurrent` | `GOMAXPROCS`, clamped to 2 through 4 | Hashes that run at once. |
| `MaxQueue` | `4*MaxConcurrent` | Callers that wait for a slot. A caller beyond the queue gets `account.ErrUnavailable` and the form returns 503. |

A waiting caller whose context ends gets `ctx.Err()`. `account.Service` passes `context.Canceled` and `context.DeadlineExceeded` through unchanged and maps other hasher errors to `account.ErrUnavailable`. Unknown and inactive accounts still verify against a dummy hash. During a rolling cost increase, the dummy hash uses the new cost while older accounts verify at their stored cost. Response time can then reveal whether a username exists until those passwords are set again. Budget memory for `MaxConcurrent` jobs on every replica.

## Use the forms or supply your own

Mount `web.Routes()` at `/auth/`. Each form has a GET page. POST from the same origin as `application/x-www-form-urlencoded`. Put each field in the body once, with no query parameters. The body limit is 8 KiB.

| Action | POST path | Fields | Success |
| --- | --- | --- | --- |
| Send invitation | App route from `web.InviteHandler("viewer")` | `username`, `email` | 201 after relay acceptance |
| Choose initial password | `/auth/invite` | `token`, `password` | 303 to login |
| Sign in | `/auth/login` | `username`, `password`, optional `next` | 303 to the checked `next`, else `Fallback` |
| Request reset | `/auth/forgot` | `email` | 202 with a generic message |
| Redeem reset | `/auth/reset` | `token`, `password` | 303 to login |
| Change own password | `/auth/change` | `old`, `password` | 303 to login |
| Sign out | `/auth/logout` | None | 303 to `AfterLogout` |

The built-in forms are small on purpose. To use your own templates, set `accounthttp.Config.Render` and pass unchanged page kinds to `accounthttp.DefaultRender`. `Render` receives an `accounthttp.Page` for every form, form result, and refusal. The routes, checks, and redirects above stay the same. Set `account.Config.BasePath` to mount outside `/auth`. To mount single routes, call `web.Handler(kind)`, which returns an error for a page kind that the configuration does not enable. See [password and OIDC on one account store](README.md#password-and-oidc-on-one-account-store).

You can also call `SignInPassword`, `RequestReset`, `AcceptInvite`, `ResetPassword`, `ChangePassword`, and `Logout` from your own handlers. Wrap those handlers in `accounts.Protect`. Add the same rate, input size, and authorization checks that `accounthttp` applies. Check any destination with `login.ReturnPath`.

## How links work

1. `Invite` creates a pending account, or rotates the link of a pending invitation with the same username, email, and role. The link lasts seven days. Change it with `Config.InviteTTL`. The app decides who can grant each role. Keep direct calls to `Invite` privileged.
2. `RequestReset(ctx, email)` runs on the caller's goroutine and returns after the mail is sent or refused. It returns nil for unknown, disabled, pending, OIDC-only, and cooling-down addresses, so give the browser the same response whatever it returns. An eligible account gets at most one reset mail per five minutes. Change that with `Config.ResetCooldown`. The newest reset link replaces the previous one and lasts 30 minutes. Change that with `Config.ResetTTL`. See the [OWASP recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
3. The `/auth/forgot` form does not call `RequestReset` on the request goroutine. It puts the address on the `accounthttp.Web` queue and returns the same 202 at once. One worker sends the queued requests, so the response time does not depend on the address. The queue holds 64 requests, and each request gets 20 seconds.
4. The mail body carries a random 256-bit secret in the URL fragment. The database stores its SHA-256 digest and kind. A mail scanner that opens the link does not redeem it. The form script removes the fragment from browser history. Keep these pages free of third-party scripts. A client that strips fragments or turns off JavaScript cannot use the built-in form.
5. A successful POST consumes the matching unexpired link and writes the password in one transaction. A reset or a password change invalidates every session and sends a confirmation email. Both require a fresh login. A failed password policy check leaves the link valid. Reopen the original message if the form was closed.

## Delivery failures

Invitations send on the caller's goroutine. After you fix a relay problem, retry `Invite` with the same arguments.

`RequestReset`, `ResetPassword`, `ChangePassword`, and `SetPassword` also send on the caller's goroutine. When an invitation or reset mail fails, the service clears that exact link in the store and returns the error. The reset cooldown still applies. A failed password change notice does not undo the change. `account.Config.OnError` receives the notice error, and the call still succeeds.

`Service` returns `ctx.Err()` when the context ends before or during a send, and `account.ErrDelivery` for a relay failure. The `/auth/forgot` queue reports throttled, dropped, and failed requests to `accounthttp.Config.OnError`. Count these errors without user or message data.

No mailbox is guaranteed delivery across restarts. If you need durable recovery requests or transactional audit records, design that flow with your persistent job system before you deploy. Implement `account.Mailer` to enqueue the message there. Never store raw reset URLs in ordinary job logs.
