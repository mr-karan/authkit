# Integrating browser login

[Quickstart](../README.md) · [Working server](../examples/web) · [Store setup](storage.md) · [Testing](testing.md)

## Choose a provider

Construct one `login.Client` per application at startup. Put the pending login store in `login.Config.Store` and call `login.New(ctx, cfg)`. `login.New` validates every registration before any network call. By default it discovers every provider eagerly and fails as a unit if any discovery request fails. Put a deadline on the parent context for the whole startup budget.

```go
attempts, err := memory.NewAttempts(1000)
if err != nil {
	return err
}
client, err := login.New(ctx, login.Config{
	Store:        attempts,
	CookiePrefix: "reports",
	Providers: []login.Provider{{
		Key:         "work",
		Issuer:      "https://id.example.org",
		ClientID:    "reports",
		Auth:        login.PublicClient(),
		CallbackURL: "https://reports.example.org/auth/callback",
		Scopes:      []string{"email"},
	}},
})
if err != nil {
	return err
}
```

Set `Config.LazyDiscovery: true` if your server must start while the identity provider is unreachable. `login.New` still rejects invalid static configuration. You can register the handlers at once. Discovery then runs during the first `Begin` or `Finish`. Concurrent callers share one discovery request per provider, and the client caches the result after the first success. A caller whose context ends stops waiting for that request. The shared request keeps running until `Config.Timeout`, so one canceled browser cannot fail discovery for the others. While the issuer is down, `Begin` and `Finish` return a `*login.Failure` with `Kind: login.Unavailable` and `Stage: login.StageDiscovery`. They write and consume no pending attempts. The next request after the issuer recovers succeeds. Provider metadata errors, such as `login.ReasonWrongDiscoveryIssuer` or an unsupported signing algorithm, then appear at the first login instead of at startup.

Each discovery and each callback's provider work has a default 10-second timeout. Set `Config.Timeout` to change it. Rebuild the client to reload configuration or metadata after discovery succeeds.

| Setting | Meaning |
| --- | --- |
| `Store` | Required `login.AttemptStore` for pending logins, shared by every provider. See [the storage guide](storage.md). |
| `CookiePrefix` | App-specific name of 1 to 63 ASCII letters, digits, underscores, or hyphens. The first character is a letter or digit. It reserves only `__Host-<prefix>-oidc-*`, or `dev-<prefix>-oidc-*` under `AllowLoopbackHTTP`. |
| `LazyDiscovery` | When `true`, `login.New` skips network discovery. Discovery runs at the first `Begin` or `Finish`. |
| `AttemptLifetime`, `MaxPending` | Lifetime of a pending login, default five minutes, between 30 seconds and one hour. Pending logins per browser, default 4, between 1 and 32. |
| `Provider.Key` | Local name with the same syntax as the cookie prefix. Register a separate pair of paths per provider. |
| `Issuer` | Exact OIDC issuer URL. Keep any path and trailing slash from the provider's metadata. |
| `ClientID` and `Auth` | Choose `PublicClient()`, `ClientSecretBasic(secret)`, or `ClientSecretPost(secret)`. Read secrets from your application's secret source. |
| `CallbackURL` | Exact registered URL with a fixed path, no query, and no fragment. Each provider needs a unique callback URL and local path. |
| `LocalCallbackPath` | Set it only if the path that reaches the Go handler differs from the public callback path. |
| `Scopes` | Additional scopes. Authkit always requests `openid`. Request `email`, `profile`, or `groups` when you need them. |
| `ReturnPrefix` and `Fallback` | Local path boundary and safe default. Use `/` for both to allow any clean local path. |
| `SigningAlgorithms` | Defaults to `RS256`. Accepts `RS256`, `ES256`, `ES384`, `PS256`, and `EdDSA` when the provider supports them. |
| `TrustedAudiences` | Extra audiences allowed beside the required client ID. Several audiences require a matching authorized party (`azp`). |
| `TokenClaims` | Extra signed ID token fields to expose, for example `[]string{"hd", "groups"}`. |
| `UserInfoClaims` | Extra UserInfo fields to expose when the ID token lacks them, for example `[]string{"groups"}`. Reserved fields are refused: `iss`, `sub`, `email`, `email_verified`, `_claim_names`, and `_claim_sources`. |

`Issuer`, `CallbackURL`, and every endpoint in the discovery document use `https`. Under `AllowLoopbackHTTP`, `http` is also allowed on `localhost`, `127.0.0.1`, and `[::1]`. An explicit port must be a decimal from 1 to 65535 with no leading zero. Authkit refuses port 0, a port above 65535, and a port such as `:0443`.

Discovery, token, key, and UserInfo requests use a bounded HTTP transport. The client refuses redirects and reads at most 1 MiB per response. `Config.Transport` accepts an application-owned, concurrency-safe transport, for example one with private CA roots. Signing keys load on demand. A cached key can verify a token while the key endpoint is down.

## Keep your existing handlers

`loginhttp.New` connects the client to `net/http`. It returns an error when `Client` is nil.

```go
web, err := loginhttp.New(loginhttp.Config{Client: client})
if err != nil {
	return err
}
if err := web.Begin(w, r, "work"); err != nil {
	loginFailed(w, r, err)
}
```

`Begin` reads the optional `next` query field. On success it sets a cookie and sends a 303. On failure it leaves the response untouched. A missing, duplicate, malformed, or unsafe destination falls back to the configured path. A return path must sit inside the configured prefix at a segment boundary. Safe query strings survive. Fragments are dropped. `login.ReturnPath(prefix, fallback, raw)` applies the same check to destinations in your own handlers.

### Limit sign-in starts

Each start writes a pending attempt. Set `Limiter`, `Limit`, and `Window` in `loginhttp.Config` to cap starts. `loginhttp.New` refuses a limiter without a positive `Limit` and `Window`. Without `ClientKey`, every start shares the key `oidc:start` across clients and providers. With `ClientKey`, the result is a suffix of that key, so each client gets its own window. An empty result uses the shared key.

```go
limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{})
if err != nil {
	return err
}
web, err := loginhttp.New(loginhttp.Config{
	Client:    client,
	Limiter:   limiter,
	Limit:     50,
	Window:    time.Minute,
	ClientKey: trustedClientIP,
})
```

Over the limit, `Begin` returns a `*login.Failure` with `Kind: login.Limited` and `Reason: login.ReasonRateLimited` and writes nothing. The start handler from `Handlers` also sets `Retry-After` before it calls `failed`. A limiter error blocks the start with `Kind: login.Unavailable` and `Reason: login.ReasonRateLimitUnavailable`. Any [`ratelimit.Limiter`](../ratelimit/ratelimit.go) works, including a shared backend for several replicas. `ratelimit.NewMemory` keeps counts in one process. `ClientKey` must read a trusted source, such as `RemoteAddr` behind no proxy or a header your proxy overwrites. Keep a per-IP limit at the edge as well.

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

`Finish` can set response headers, including the expiry of the login cookie. It leaves the status and body to you. An app that uses the handler pair must also leave the response uncommitted in its `SignIn` hook.

For another HTTP stack, call `login.Client.Begin` and `Finish` with `login.Request`. Pass the unmodified method, the escaped path, the raw query without `?`, and all cookies including duplicates. Set the returned start cookie before you redirect. Always apply a non-nil deletion cookie from `Finish`, even on error. Never rebuild the raw query from parsed fields.

## Admit a verified identity

Use `id.ExternalID()` as the account key. It holds the exact issuer and subject. Enforce uniqueness in the application. Decide separately how an existing account can be linked. Avoid automatic linking or admin promotion by email. With the optional account service, `accounts.AdmitOIDC(admit)` runs this decision as a hook and stores the result. See [the cookbook](cookbook/README.md#add-oidc-to-the-same-application).

```go
email, ok := id.VerifiedEmail()
if !ok || !login.DomainIn(email, allowedDomains) {
	return errNotAdmitted
}
```

`VerifiedEmail` requires explicit verification and a bare address from the same source. `DomainIn` compares full domains without regard to case. It never expands wildcards or subdomains. An empty list matches nothing. If your policy permits any domain, write that choice in your own code.

For organization or team membership, follow your provider's rules. A company email address alone does not prove membership.

- Use `id.TokenString("hd")`, `id.TokenStrings("groups")`, or `id.TokenKeys("roles")` when the claim must come from the signed ID token. A UserInfo field never satisfies these methods.
- Use `id.ClaimString(name)`, `id.ClaimStrings("groups")`, or `id.ClaimKeys("roles")` when you also configured `UserInfoClaims`. An IdP that omits `groups` from the ID token can then supply them from UserInfo. Call `id.Source("groups")` to tell `login.IDToken` from `login.UserInfo`.
- `TokenStrings` and `ClaimStrings` return `([]string{}, true)` for an explicit JSON `[]`. They return `(nil, false)` for a missing or `null` value, a non-array, and an array with a non-string, `null`, or empty string element.
- Some providers send groups or roles as a JSON object keyed by name, such as `{"oncall":{},"admin":{}}`. `id.ClaimKeys("roles")` returns the sorted names, here `[]string{"admin", "oncall"}`. `id.TokenKeys("roles")` does the same and refuses a claim from UserInfo.
- `ClaimKeys` and `TokenKeys` discard the values. A provider can put a scope, such as an organization or project, or a deny flag in the value. Read the raw JSON with `id.RawClaim("roles")` or decode it with `login.Claim[T]`, then check the value yourself. For example, `ClaimKeys` returns `admin` for `{"admin":{"org":"7"}}`, which can limit the role to organization 7, and also for `{"admin":{"enabled":false}}`.
- `ClaimKeys` returns `([]string{}, true)` for an explicit JSON `{}`. It returns `(nil, false)` for a missing or `null` value, a non-object, an object with an empty name, and an object in which any value is `null` or `false`. One such value rejects the whole claim, as a `null` element does in `ClaimStrings`. Every other value keeps its name, including `0`, `""`, the string `"false"`, `[]`, and `{}`. `ClaimKeys` never reads an array, so pick `ClaimStrings` or `ClaimKeys` to match your provider.
- `ClaimKeys` compares names exactly. Case, Unicode normalization form, and whitespace all count, so `"admin"`, `"Admin"`, and `"admin "` are three names. A repeated name appears once.
- `id.RawClaim(name)` returns a copy of the JSON value and its `login.Source`. It returns `(nil, login.Missing, false)` for a missing or `null` claim. Only the claims in `TokenClaims` and `UserInfoClaims` are available. `login.Claim[T](id, name)` and `login.TokenClaim[T](id, name)` decode the value into `T`. Never trust profile text as HTML.

### UserInfo, extra claims, and overage

`EmailVerified` is a `*bool`. Nil means absent or null. False is an explicit negative and always suppresses email fallback. `AllowStringEmailVerified` accepts the exact strings `"true"` and `"false"` for providers that send them.

| `Provider.UserInfo` | When authkit requests email and profile from UserInfo |
| --- | --- |
| `login.UserInfoOff` (default) | Never. With `UserInfoClaims` set, it reads only the listed extra claims. |
| `login.WhenEmailMissing` | Email is missing or blank. |
| `login.WhenEmailOrVerificationMissing` | Email is missing or blank, or the verification flag is missing. |
| `login.UserInfoBestEffort` | Same trigger as `WhenEmailOrVerificationMissing`. A missing or different email in UserInfo does not fail the login. |

When `UserInfoClaims` is set, discovery requires a `userinfo_endpoint`. The callback calls UserInfo once if a listed claim is still missing after the ID token claims are read. A claim in both `TokenClaims` and `UserInfoClaims` comes from the ID token when present, with no extra request. UserInfo never overwrites an ID token claim. When the client calls UserInfo only for `UserInfoClaims`, it leaves the ID token `email` and `email_verified` values untouched, including an explicit `false`. UserInfo then does not need to return `email`.

In `WhenEmailMissing` and `WhenEmailOrVerificationMissing`, UserInfo must match the token subject and return a nonempty email. A missing or different email fails the login with `login.ReasonInvalidProfile`.

In `UserInfoBestEffort`, a login can succeed without a usable UserInfo email.

- If neither the ID token nor UserInfo has an email, `Identity.Email` is empty and `Source("email")` is `login.Missing`.
- If the ID token has an email without `email_verified`, and UserInfo omits the email or returns another one, the login keeps the ID token email. `EmailVerified` stays nil and `Source("email")` is `login.IDToken`. The two halves never mix.

Every mode still fails on a transport error, a timeout, a non-2xx response, a subject mismatch, malformed JSON, a wrong profile field type, and a `UserInfoClaims` overage. Malformed JSON and a non-string `email` fail with `login.ReasonInvalidResponse`.

Email and its verification flag move together, even when the new flag is nil. Name and picture only fill missing values. `id.Source("email")` reports `login.IDToken`, `login.UserInfo`, or `login.Missing`.

**Claim overage.** An IdP can omit a requested claim and point to it with `_claim_names` or `_claim_sources`, for example when a user is in too many groups. Authkit then fails the callback with `Kind: login.Denied`, `Reason: login.ReasonClaimOverage`, and `Field` set to the claim name. `Stage` is `login.StageVerify` or `login.StageUserInfo`. A silent missing claim would otherwise admit nobody without an explanation. If the claim is also in `UserInfoClaims` and UserInfo returns it inline, the login succeeds. Overage for claims your app did not request is ignored.

## Handle failures

Every login error that `login` and `loginhttp` return is a `*login.Failure`. Match the kind with `errors.Is` and one of the sentinels `login.ErrDenied`, `login.ErrLimited`, `login.ErrUnavailable`, and `login.ErrMisconfigured`. Use `errors.As` to read the details.

```go
var failure *login.Failure
switch {
case errors.Is(err, login.ErrDenied):
	http.Error(w, "Start sign-in again", http.StatusBadRequest)
case errors.Is(err, login.ErrLimited):
	http.Error(w, "Too many sign-ins", http.StatusTooManyRequests)
case errors.As(err, &failure):
	slog.ErrorContext(r.Context(), "login", "failure", failure)
	http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
default:
	http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
}
```

`Failure.Stage` is a `login.Stage` and `Failure.Reason` is a `login.Reason`. Compare them with the exported constants, such as `login.StageDiscovery` and `login.ReasonConfigChanged`. `Failure.LogValue` logs the kind, stage, reason, provider key, field, OAuth error code, and HTTP status. `Unwrap` returns only `context.Canceled`, `context.DeadlineExceeded`, or nil.

For `login.ReasonAudienceInvalid`, also log `Failure.Audiences`. It lists the ID token `aud` values that are neither `ClientID` nor in `TrustedAudiences`. It holds at most the first 5 refused values, so the token may carry more. Each non-printable rune becomes U+FFFD, including non-ASCII spaces and zero-width characters. Each value is cut to at most 128 bytes. Log the values with `%q` or a JSON handler so they stay distinct. Check the IdP for the full list before you edit `TrustedAudiences`. A token whose `aud` omits `ClientID` fails earlier with `login.ReasonInvalidToken` and reports no audiences. Never print request URLs, headers, raw identity data, or an arbitrary error from your account store.

| Sentinel | Kind | Suggested response |
| --- | --- | --- |
| `login.ErrDenied` | `login.Denied` | Offer a fresh sign-in. Cancellation, a spent state, a rejected code, and an invalid identity all reach this path. |
| `login.ErrLimited` | `login.Limited` | Return 429. Finish an open login or wait for an attempt cookie to expire. |
| `login.ErrUnavailable` | `login.Unavailable` | Return 503. Check store capacity, connectivity, timeouts, and signing key availability. |
| `login.ErrMisconfigured` | `login.Misconfigured` | Alert the operator. Check `Field` and the registered provider details. |

A matching callback spends its attempt before the code exchange. A provider rejection also spends it. Never retry the same code with a different verifier. Handle a browser reload with the application's existing session or start again.

## Deployment checklist

1. Register a separate HTTPS callback for every issuer. Enforce the public host and TLS at the server or trusted proxy. Authkit never builds redirect URIs from incoming headers.
2. If the proxy strips `/app` from `https://example.org/app/callback`, set `LocalCallbackPath: "/callback"`. Use a top-level GET callback. Form POST callbacks are not supported.
3. Use a distinct cookie prefix per app. In production, `login` reserves only `__Host-<CookiePrefix>-oidc-<digest>`. With `AllowLoopbackHTTP`, it reserves `dev-<CookiePrefix>-oidc-<digest>`. Your application can name its own session cookie `__Host-<CookiePrefix>-session`, with `Secure`, `Path=/`, and no `Domain`. Over loopback HTTP, use `dev-<CookiePrefix>-session`. These names never collide with login cookies or count toward the pending login limit. Production login cookies are host-only, Secure, HttpOnly, SameSite=Lax, and scoped to `/`. `AllowLoopbackHTTP` permits HTTP only on localhost, 127.0.0.1, and [::1].
4. Give the attempt store a hard capacity and limit starts with `loginhttp.Config.Limiter` or at the edge. A browser that presents `MaxPending` pending login cookies cannot start another. This check cannot limit clients that omit cookies or start in parallel.
5. Create or rotate the authenticated session after admission. Protect mutations against CSRF. Implement local logout, account disablement, revocation, and authorization in your app. Authkit never keeps raw ID tokens, so RP-initiated IdP logout stays out of scope. See [the report example](application-access.md).
6. Redact callback queries and cookies at the app, proxy, and telemetry layers. Never log the authorization URL, attempt records, credential material, or the full identity. Keep server clocks synchronized.
