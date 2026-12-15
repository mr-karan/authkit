# Integrating browser login

[Quickstart](../README.md) · [Working server](../examples/web) · [Store setup](storage.md) · [Testing](testing.md)

## Choose a provider

Construct one `login.Client` per application at startup. `login.New` validates all registrations before discovery. It fails as a unit if any discovery request fails. Put a deadline on the parent context for the entire startup budget. Each discovery and each callback's provider work has a default 10-second timeout. Set `Config.Timeout` to change it. Rebuild the client to reload metadata.

| Setting | Meaning |
| --- | --- |
| `CookiePrefix` | App-specific name. Use 1–63 ASCII letters, digits, underscores, or hyphens, starting with a letter or digit. |
| `Provider.Key` | Local name with the same syntax as the cookie prefix. Register a separate pair of paths per provider. |
| `Issuer` | Exact OIDC issuer URL. Keep any path and trailing slash from the provider's metadata. |
| `ClientID` and `Auth` | Choose `PublicClient()`, `ClientSecretBasic(secret)`, or `ClientSecretPost(secret)`. Read secrets from your application's secret source. |
| `CallbackURL` | Exact registered URL with a fixed path, no query, and no fragment. Each provider needs a unique callback URL and local path. |
| `LocalCallbackPath` | Set only if the path reaching the Go handler differs from the public callback path. |
| `Scopes` | Additional scopes. Authkit always requests `openid`. Request `email` and `profile` when needed. |
| `ReturnPrefix` and `Fallback` | Local path boundary and safe default. Use `/` for both to allow any clean local path. |
| `SigningAlgorithms` | Defaults to RS256. Allowed choices are provider-supported RS256 and ES256. |
| `TrustedAudiences` | Extra audiences permitted alongside the required client ID. Multiple audiences require a matching authorized party (`azp`). |
| `TokenClaims` | Extra ID token fields to expose, for example `[]string{"hd", "groups"}`. Request any corresponding scopes as well. |

Discovery, token, key and optional UserInfo requests use a bounded HTTP transport. Redirects are refused and responses are limited to 1 MiB. `Config.Transport` accepts an application-owned, concurrency-safe transport, for example one with private CA roots. Signing keys load on demand. An upstream cache hit can succeed during a key endpoint outage.

## Keep your existing handlers

`web := loginhttp.New(client)` exposes the same two operations the handler pair uses. You choose the provider from your registered routes.

```go
if err := web.Begin(w, r, "work"); err != nil {
    loginFailed(w, r, err)
}
```

Begin reads the optional `next` query field. On success it sets a cookie and sends a 303. On failure the response is untouched. A missing, duplicate, malformed or unsafe destination falls back to the configured path. Return paths must be inside the configured prefix at a segment boundary. Safe query strings survive. Fragments are dropped.

```go
result, err := web.Finish(w, r, "work")
if err != nil {
    loginFailed(w, r, err)
    return
}
if err := admitAndStartSession(w, r, result.Identity); err != nil {
    admissionFailed(w, r, err)
    return
}
http.Redirect(w, r, result.Next, http.StatusSeeOther)
```

Finish can set response headers, including expiration of the login cookie. It leaves the status and body to you. An app using the handler pair must also leave the response uncommitted in its `SignIn` hook.

For another HTTP stack, use `login.Client.Begin` and `Finish` with `login.Request`. Pass the unmodified method, escaped path, raw query without `?`, and all cookies including duplicates. Set the returned start cookie before redirecting. Always apply a non-nil deletion cookie from Finish, even on error. Never rebuild the raw query from parsed fields.

## Admit a verified identity

Use `id.ExternalID()` as the account key. It contains the exact issuer and subject. Enforce uniqueness in the application. Decide separately how an existing account can be linked. Avoid automatic linking or admin promotion by email.

```go
email, ok := id.VerifiedEmail()
if !ok || !login.DomainIn(email, allowedDomains) {
    return errNotAdmitted
}
```

`VerifiedEmail` requires explicit verification and a bare address from the same source. `DomainIn` compares full domains case-insensitively. It never expands wildcards or subdomains. An empty list matches nothing. If your policy permits unrestricted domains, express that choice explicitly.

For organization membership, follow your provider's rules. For example, request Google's `hd` via `TokenClaims`, check the configured Google issuer and use `id.TokenString("hd")`. A company email address alone does not prove membership. `id.Claims` contains only selected ID token claims, available as JSON for application-specific types. Never trust profile text as HTML.

### UserInfo and email verification

`EmailVerified` is a `*bool`. Nil means absent or null. False is an explicit negative and always suppresses fallback. The optional `AllowStringEmailVerified` accepts exact string booleans for providers that require them.

| `Provider.UserInfo` | When authkit requests a profile |
| --- | --- |
| `login.UserInfoOff` (default) | Never |
| `login.WhenEmailMissing` | Email is missing or blank |
| `login.WhenEmailOrVerificationMissing` | Email is missing or blank, or the verification flag is missing |

UserInfo must match the token subject and return a nonempty email. A conflicting email fails login. Email and its verification flag move together, even when the new flag is nil. Name and picture only fill missing values. `id.Source("email")` reports `login.IDToken`, `login.UserInfo` or `login.Missing`. A requested lookup that fails aborts the callback.

## Handle failures

Use `errors.As(err, &failure)` with `var failure *login.Failure`. Log the controlled stage, reason, provider key and HTTP status. Avoid printing request URLs, headers, raw identity data or an arbitrary error from your account store.

| Kind | Suggested response |
| --- | --- |
| `login.Denied` | Offer a fresh sign-in. Cancellation, spent state, rejected codes and invalid identities can all reach this path. |
| `login.Limited` | Return 429. Finish an open login or wait for an attempt cookie to expire. |
| `login.Unavailable` | Return 503. Check store capacity, connectivity, timeouts and signing-key availability. |
| `login.Misconfigured` | Alert the operator. Check `Field` and the registered provider details. |

A matching callback spends its attempt before code exchange. A provider rejection also spends it. Never retry the same code with a different verifier. Handle a browser reload using the application's existing session or start again.

## Deployment checklist

1. Register a separate HTTPS callback for every issuer. Enforce the public host and TLS at the server or trusted proxy. Authkit never constructs redirect URIs from incoming headers.
2. If the proxy strips `/app` from `https://example.org/app/callback`, set `LocalCallbackPath: "/callback"`. Use a top-level GET callback. Form POST callbacks are unsupported.
3. Use a distinct cookie prefix per app. Production login cookies are host-only, Secure, HttpOnly, SameSite=Lax and scoped to `/`. Explicit `AllowLoopbackHTTP` permits HTTP only on localhost, 127.0.0.1 or [::1]. A loopback HTTP callback uses a separate development prefix without Secure.
4. Configure a hard store capacity and rate-limit starts. A browser presenting four pending login cookies cannot start a fifth. This check cannot limit clients that omit cookies or start concurrently.
5. Create or rotate the authenticated session after admission. Protect mutations against CSRF. Implement logout, account disablement, revocation and authorization in your app. See [the report example](application-access.md).
6. Redact callback queries and cookies at the app, proxy and telemetry layers. Never log the authorization URL, attempt records, credential material or the full identity. Keep server clocks synchronized.
