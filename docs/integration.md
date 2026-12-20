# Integrating browser login

[Quickstart](../README.md) · [Working server](../examples/web) · [Store setup](storage.md) · [Testing](testing.md)

## Choose a provider

Construct one `login.Client` per application at startup. `login.New` validates every registration statically before any network call. By default it discovers every provider eagerly and fails as a unit if any discovery request fails. Put a deadline on the parent context for the entire startup budget.

If your server must start even when the identity provider is temporarily unreachable, set `Config.LazyDiscovery: true`. Static configuration still fails fast in `login.New`, `loginhttp.New(client).Handlers(...)` can be registered immediately, and discovery runs on demand during the first `Begin` or `Finish`. Concurrent discovery requests coalesce into one upstream call and cache the result once discovery succeeds. While the issuer is down, `Begin` and `Finish` return `login.Unavailable` (`Stage: "discovery"`) without writing or consuming pending attempts, and recover automatically on the next request once the issuer returns. The tradeoff is that provider metadata errors (such as `wrong_discovery_issuer` or unsupported signing algorithms) surface on first login rather than at startup.

Each discovery and each callback's provider work has a default 10-second timeout. Set `Config.Timeout` to change it. Rebuild the client to reload configuration or metadata after discovery succeeds.

| Setting | Meaning |
| --- | --- |
| `CookiePrefix` | App-specific name. Use 1–63 ASCII letters, digits, underscores, or hyphens, starting with a letter or digit. Reserves only `__Host-<prefix>-oidc-*` (or `dev-<prefix>-oidc-*` under `AllowLoopbackHTTP`). |
| `LazyDiscovery` | When `true`, defer network discovery from `login.New` until the first `Begin` or `Finish` so startup survives a temporary IdP outage. |
| `Provider.Key` | Local name with the same syntax as the cookie prefix. Register a separate pair of paths per provider. |
| `Issuer` | Exact OIDC issuer URL. Keep any path and trailing slash from the provider's metadata. |
| `ClientID` and `Auth` | Choose `PublicClient()`, `ClientSecretBasic(secret)`, or `ClientSecretPost(secret)`. Read secrets from your application's secret source. |
| `CallbackURL` | Exact registered URL with a fixed path, no query, and no fragment. Each provider needs a unique callback URL and local path. |
| `LocalCallbackPath` | Set only if the path reaching the Go handler differs from the public callback path. |
| `Scopes` | Additional scopes. Authkit always requests `openid`. Request `email`, `profile` or `groups` when needed. |
| `ReturnPrefix` and `Fallback` | Local path boundary and safe default. Use `/` for both to allow any clean local path. |
| `SigningAlgorithms` | Defaults to RS256. Allowed choices are provider-supported RS256 and ES256. |
| `TrustedAudiences` | Extra audiences permitted alongside the required client ID. Multiple audiences require a matching authorized party (`azp`). |
| `TokenClaims` | Extra signed ID token fields to expose, for example `[]string{"hd", "groups"}`. Use `login.TokenClaim[T](id, name)` for typed JSON decoding. |
| `UserInfoClaims` | Extra UserInfo fields to expose when missing from the ID token, for example `[]string{"groups"}`. Cannot include reserved fields (`iss`, `sub`, `email`, `email_verified`, `_claim_names`, `_claim_sources`). |

Discovery, token, key and optional UserInfo requests use a bounded HTTP transport. Redirects are refused and responses are limited to 1 MiB. `Config.Transport` accepts an application-owned, concurrency-safe transport, for example one with private CA roots. Signing keys load on demand. An upstream cache hit can succeed during a key endpoint outage.

## Keep your existing handlers

`web := loginhttp.New(client)` exposes the same two operations the handler pair uses. You choose the provider from your registered routes.

```go
if err := web.Begin(w, r, "work"); err != nil {
    loginFailed(w, r, err)
}
```

Begin reads the optional `next` query field. On success it sets a cookie and sends a 303. On failure the response is untouched. A missing, duplicate, malformed or unsafe destination falls back to the configured path. Return paths must be inside the configured prefix at a segment boundary. Safe query strings survive. Fragments are dropped. `login.ReturnPath(prefix, fallback, raw)` applies the same check to destinations in your own handlers.

### Limit sign-in starts

Each start writes a pending attempt. `loginhttp.New(client).WithStartLimit(perSecond, burst)` returns a `Web` whose `Begin` and start handler share one token bucket per process, across clients and providers. For a shared or custom backend, pass any [`ratelimit.Limiter`](../ratelimit/ratelimit.go) via `WithRateLimiter(limiter, limit, window)`; limiter errors fail closed with `login.Unavailable` and `Reason: "rate_limit_unavailable"`. Use `WithClock` to inject a test clock. Over the limit, `Begin` returns a `*login.Failure` with `Kind: login.Limited` and `Reason: "rate_limited"` and writes nothing. The start handler also sets `Retry-After` before calling `failed`. Pair start limits with a per-IP limit at the edge.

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

Use `id.ExternalID()` as the account key. It contains the exact issuer and subject. Enforce uniqueness in the application. Decide separately how an existing account can be linked. Avoid automatic linking or admin promotion by email. With the optional account service, `accounts.AdmitOIDC(admit)` runs this decision as a hook and stores the result. See [the cookbook](cookbook/README.md#add-oidc-to-the-same-application).

```go
email, ok := id.VerifiedEmail()
if !ok || !login.DomainIn(email, allowedDomains) {
    return errNotAdmitted
}
```

`VerifiedEmail` requires explicit verification and a bare address from the same source. `DomainIn` compares full domains case-insensitively. It never expands wildcards or subdomains. An empty list matches nothing. If your policy permits unrestricted domains, express that choice explicitly.

For organization or team membership, follow your provider's rules. A company email address alone does not prove membership.

- Use `id.TokenString("hd")` or `id.TokenStrings("groups")` when the claim must come from the signed ID token (`id.Source(name) == login.IDToken`). A UserInfo field never satisfies `TokenString` or `TokenStrings`.
- Use `id.ClaimString(name)` or `id.ClaimStrings("groups")` when you also configured `UserInfoClaims` so an IdP that omits `groups` from the ID token can supply them from UserInfo. Check `id.Source("groups")` if you need to distinguish `login.IDToken` from `login.UserInfo`.
- Both `TokenStrings` and `ClaimStrings` return `([]string{}, true)` for an explicit JSON `[]` and `(nil, false)` for missing, `null`, non-array, non-string, `null`-element or empty-string-element values.
- Some providers send groups or roles as a JSON object keyed by name, such as `{"oncall":{},"admin":{}}`. Use `id.ClaimKeys("roles")` to read the names. It sorts the names, so the example returns `[]string{"admin", "oncall"}`. Like `ClaimStrings`, it accepts the claim from the ID token or UserInfo. When the claim must come from the signed ID token, also check `id.Source("roles") == login.IDToken`.
- `ClaimKeys` discards the values. If your provider puts a scope, such as an organization or project, or a deny flag in the value, decode `id.Claims["roles"]` and check the value yourself. For example, `ClaimKeys` returns `admin` for `{"admin":{"org":"7"}}`, which can limit the role to organization 7, and for `{"admin":{"enabled":false}}`.
- `ClaimKeys` returns `([]string{}, true)` for an explicit JSON `{}`. It returns `(nil, false)` for missing, `null`, or non-object values, for an object with an empty name, and for an object in which any value is `null` or `false`. One such value rejects the whole claim, as a `null` element does in `ClaimStrings`. Any other value, including `0`, `""`, the string `"false"`, `[]`, and `{}`, keeps its name. `ClaimKeys` never reads an array, so pick `ClaimStrings` or `ClaimKeys` to match your provider.
- `ClaimKeys` compares names exactly. Case, Unicode normalization form, and whitespace all count, so `"admin"`, `"Admin"`, and `"admin "` are three names. A repeated name appears once.
- `id.Claims` holds only requested `TokenClaims` and `UserInfoClaims` as raw JSON for application-specific types. Never trust profile text as HTML.

### UserInfo, extra claims and overage

`EmailVerified` is a `*bool`. Nil means absent or null. False is an explicit negative and always suppresses email fallback. The optional `AllowStringEmailVerified` accepts exact string booleans for providers that require them.

| `Provider.UserInfo` | When authkit requests email/profile from UserInfo |
| --- | --- |
| `login.UserInfoOff` (default) | Never (unless `UserInfoClaims` is set, which reads only the listed extra claims) |
| `login.WhenEmailMissing` | Email is missing or blank |
| `login.WhenEmailOrVerificationMissing` | Email is missing or blank, or the verification flag is missing |
| `login.UserInfoBestEffort` | Same trigger as `WhenEmailOrVerificationMissing`, but a missing or mismatched email in UserInfo continues instead of failing |

When `UserInfoClaims` is configured, authkit verifies `userinfo_endpoint` during discovery and calls UserInfo once if any listed claim is still missing after reading `TokenClaims`. Listing a claim in both `TokenClaims` and `UserInfoClaims` prefers the ID token without an extra UserInfo request and falls back to UserInfo only when absent. An ID token claim is never overwritten by UserInfo. When UserInfo is called solely for `UserInfoClaims`, ID token `email` and `email_verified` values (including explicit `false`) are left untouched and UserInfo does not need to return `email`.

In `WhenEmailMissing` and `WhenEmailOrVerificationMissing`, UserInfo must match the token subject and return a nonempty email; a missing or conflicting email fails login with `invalid_profile`. In `UserInfoBestEffort`, a missing email in both places leaves `Identity.Email` empty with `Source("email") == login.Missing`, and a missing or conflicting email in UserInfo when the ID token supplied an unverified email keeps the ID token's email unverified (`EmailVerified == nil`, `Source("email") == login.IDToken`, never mixing halves). Transport failures, timeouts, non-2xx responses, subject mismatches, malformed JSON or profile field types, and `UserInfoClaims` overages still fail with the same `Unavailable` or `Denied` errors in every mode (including `invalid_response` when UserInfo returns malformed JSON or a non-string `email`).

Email and its verification flag move together, even when the new flag is nil. Name and picture only fill missing values. `id.Source("email")` reports `login.IDToken`, `login.UserInfo` or `login.Missing`.

**Claim overage (`_claim_names` / `_claim_sources`).** If an IdP omits a requested `TokenClaims` or `UserInfoClaims` field and signals distributed or aggregated claims via `_claim_names` or `_claim_sources` (for example, when a user exceeds the IdP's group limit), authkit fails the callback with `*login.Failure{Kind: login.Denied, Reason: "claim_overage", Field: "<claim>"}` (`Stage: "verify"` or `"userinfo"`) rather than returning a missing claim that would silently admit nobody. If the claim is also listed in `UserInfoClaims` and UserInfo returns it inline without overage, login succeeds. Overaged claims that your app did not request are ignored.

## Handle failures

Use `errors.As(err, &failure)` with `var failure *login.Failure`. Log the controlled stage, reason, provider key and HTTP status. For `audience_invalid`, also log `Audiences`, the ID token `aud` values that are neither `ClientID` nor in `TrustedAudiences`. It holds at most the first 5 refused values, so the token may carry more. Each non-printable rune, including non-ASCII spaces and zero-width characters, becomes U+FFFD, and each value is cut to at most 128 bytes, so a value may be truncated. Log the values with `%q` or a JSON handler so they stay distinct. Check the IdP for the full list before you edit `TrustedAudiences`. A token whose `aud` omits `ClientID` fails earlier as `invalid_token` and reports no audiences. Avoid printing request URLs, headers, raw identity data or an arbitrary error from your account store.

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
3. Use a distinct cookie prefix per app. `login` reserves only `__Host-<CookiePrefix>-oidc-<digest>` in production (and `dev-<CookiePrefix>-oidc-<digest>` when `AllowLoopbackHTTP` is enabled). Your application may safely name its own session cookie `__Host-<CookiePrefix>-session` (with `Secure`, `Path=/`, and no `Domain`, or `dev-<CookiePrefix>-session` over loopback HTTP) without colliding with login cookies or counting toward the four-pending-attempt limit. Production login cookies are host-only, Secure, HttpOnly, SameSite=Lax and scoped to `/`. Explicit `AllowLoopbackHTTP` permits HTTP only on localhost, 127.0.0.1 or [::1].
4. Configure a hard store capacity and rate-limit starts with `WithStartLimit` or at the edge. A browser presenting four pending login cookies cannot start a fifth. This check cannot limit clients that omit cookies or start concurrently.
5. Create or rotate the authenticated session after admission. Protect mutations against CSRF. Implement local logout, account disablement, revocation and authorization in your app. RP-initiated IdP logout is permanently out of scope because authkit never retains raw ID tokens. See [the report example](application-access.md).
6. Redact callback queries and cookies at the app, proxy and telemetry layers. Never log the authorization URL, attempt records, credential material or the full identity. Keep server clocks synchronized.
