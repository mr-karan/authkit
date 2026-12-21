# Test the sign-in boundary

[`logintest`](../logintest/issuer.go) starts a loopback TLS provider with an ephemeral RS256 key. It serves discovery, token, public key, and UserInfo endpoints. `Authorize` stands in for the human at the provider. Your application still sends a real token request, supplies a PKCE verifier, and verifies a signed ID token.

## Exercise a callback

This test uses `net/http/httptest` recorders. To test your integration, mount your own handlers instead and assert the resulting account or session.

```go
package web_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/store/memory"
)

func TestLogin(t *testing.T) {
	issuer := logintest.New(t)
	attempts, err := memory.NewAttempts(8)
	if err != nil {
		t.Fatal(err)
	}
	cfg := issuer.Config()
	cfg.Store = attempts
	client, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	web, err := loginhttp.New(loginhttp.Config{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://app.example/login?next=/reports", nil)
	if err := web.Begin(start, r, "test"); err != nil {
		t.Fatal(err)
	}

	callback := issuer.Authorize(t, start.Header().Get("Location"), map[string]any{
		"sub": "user-42", "email": "alice@example.org", "email_verified": true,
	})
	r = httptest.NewRequest(http.MethodGet, callback, nil)
	for _, cookie := range start.Result().Cookies() {
		r.AddCookie(cookie)
	}
	result, err := web.Finish(httptest.NewRecorder(), r, "test")
	if err != nil {
		t.Fatal(err)
	}
	if result.Identity.Subject != "user-42" || result.Next != "/reports" {
		t.Fatal("unexpected login result")
	}
	if _, err := web.Finish(httptest.NewRecorder(), r, "test"); err == nil || issuer.Exchanges() != 1 {
		t.Fatal("replayed callback reached the token endpoint or succeeded")
	}
}
```

The [complete example test](../examples/web/main_test.go) also uses a cookie jar, the application's session middleware, and its logout route. The examples have their own module in [examples/go.mod](../examples/go.mod). Run their tests from that directory.

```sh
cd examples && go test -race ./...
```

The test issuer shuts down during test cleanup. Use only synthetic data.

## Test another signing algorithm

`issuer.SetAlgorithm(t, alg)` generates a fresh key for `alg` and sets `issuer.Provider.SigningAlgorithms` to `[]string{alg}`. Call it before `issuer.Config()`. It accepts `RS256`, `PS256`, `ES256`, `ES384`, and `EdDSA`.

```go
issuer := logintest.New(t)
issuer.SetAlgorithm(t, "EdDSA")
cfg := issuer.Config()
cfg.Store = attempts
```

`issuer.Rotate(t)` replaces the key and keeps the algorithm.

## Build a verified identity for admission tests

`issuer.Identity(t, idClaims, userInfoClaims)` runs the loopback authorization code flow with an ephemeral client and attempt store and returns the verified `login.Identity`. Non-standard keys in `idClaims` are requested as `TokenClaims`, and non-reserved keys in `userInfoClaims` are requested as `UserInfoClaims` under `login.UserInfoBestEffort`. The helper leaves `issuer.Provider` and `SetUserInfo` unchanged, so concurrent tests can share one issuer.

```go
issuer := logintest.New(t)
id := issuer.Identity(t,
	map[string]any{"sub": "user-42", "email": "alice@example.org", "email_verified": true},
	map[string]any{"groups": []string{"report-admins"}},
)
```

## Check failure behavior

| Scenario | How to exercise it | What to assert |
| --- | --- | --- |
| Foreign browser | Omit the start cookie. | No exchange and no session. |
| Invalid token | Override `aud`, `nonce`, `iss`, or `exp` in `Authorize`. | Admission never runs. |
| Rotated key | Call `issuer.Rotate(t)` after the first successful verification and start a second login. | Both callbacks succeed. |
| Elliptic or EdDSA key | Call `issuer.SetAlgorithm(t, "ES256")` or `issuer.SetAlgorithm(t, "EdDSA")` before `Config()`. | The callback succeeds. |
| Missing verification | Return an email without `email_verified`, with UserInfo off. | `VerifiedEmail` returns false. |
| Profile mismatch | Set `issuer.Provider.UserInfo` before `Config()`, then call `issuer.SetUserInfo` with another `sub`. | The callback fails. |
| UserInfo extra claims | Set `issuer.Provider.UserInfoClaims = []string{"groups"}` and fill `issuer.SetUserInfo`. | `ClaimStrings("groups")` succeeds, `TokenStrings("groups")` returns false, and `Source("groups")` is `login.UserInfo`. |
| Raw claim | Add `"hd"` to `issuer.Provider.TokenClaims` and return it from `Authorize`. | `RawClaim("hd")` returns the JSON value with `login.IDToken`. |
| Best-effort UserInfo | Set `issuer.Provider.UserInfo = login.UserInfoBestEffort` and omit `email` from the token and from UserInfo. | The callback succeeds with `Email == ""` and `Source("email")` is `login.Missing`. A transport, HTTP, or subject error still fails. |
| Wrong claim shape | Return `roles` as an array to an app that reads it with `ClaimKeys`. | `ClaimKeys("roles")` returns false and admission denies the login. |
| Claim overage | Return `_claim_names` and `_claim_sources` for a requested claim such as `groups`. | `errors.Is(err, login.ErrDenied)`, with `Reason: login.ReasonClaimOverage` and `Field: "groups"`. |
| Rejected account | Return an error from your sign-in hook. | No authenticated cookie and no success redirect. |

Never log the recorded `Location`, cookies, or the full callback on failure. The issuer is a test fixture for one registered client. Before you deploy, also check the real provider's discovery values, callback registration, claims, and proxy paths in your own staging environment.

## Test a custom store

`store/storetest` holds the conformance suites that the built-in stores pass. Call them from a test in your store's package.

```go
func TestAccounts(t *testing.T) {
	storetest.TestAccounts(t, func(t *testing.T) account.Store {
		return openEmptyStore(t)
	})
}
```

- `storetest.TestAccounts` checks lookups, uniqueness, `Tx` commit, and `Tx` rollback when the callback returns an error and when it panics. It also checks `SessionStore`, `SessionTx`, and `SessionAuthenticator` when the store implements them. Return an isolated, empty store from each call.
- `storetest.TestSessions` checks a standalone `account.SessionStore`, including expiry-only `PurgeSessions`.
- `storetest.TestAttempts` checks key collisions, single-use concurrent `Take`, concurrent capacity limits, expiry boundaries, cancellation, and the optional `Purge`. Return two handles on one backend, on separate connections.

See [storage](storage.md) for the store contracts and [contributing](../CONTRIBUTING.md) for database tests and CI commands.
