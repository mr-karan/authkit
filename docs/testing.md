# Test the sign-in boundary

[`logintest`](../logintest/issuer.go) starts a loopback TLS provider with an ephemeral RSA key. It serves discovery, token, public key and UserInfo endpoints. `Authorize` stands in for the human at the provider. Your application still sends a real token request, supplies a PKCE verifier and verifies a signed ID token.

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
    store, err := memory.NewAttempts(8)
    if err != nil {
        t.Fatal(err)
    }
    client, err := login.New(t.Context(), issuer.Config(), store)
    if err != nil {
        t.Fatal(err)
    }
    web := loginhttp.New(client)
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

The [complete example test](../examples/web/main_test.go) also uses a cookie jar, the application's session middleware and its logout route. The test issuer closes automatically. Use only synthetic data.

## Check failure behavior

| Scenario | How to exercise it | What to assert |
| --- | --- | --- |
| Foreign browser | Omit the start cookie | No exchange and no session |
| Invalid token | Override `aud`, `nonce`, `iss` or `exp` in `Authorize` | Admission never runs |
| Rotated key | Call `issuer.Rotate(t)` after the first successful verification and start a second login | Both callbacks succeed |
| Missing verification | Return email without `email_verified`, with UserInfo disabled | `VerifiedEmail` returns false |
| Profile mismatch | Set `issuer.Provider.UserInfo` before `Config()`, then use `issuer.SetUserInfo` with another `sub` | Callback fails |
| UserInfo extra claims | Set `issuer.Provider.UserInfoClaims = []string{"groups"}` and populate `issuer.SetUserInfo` | `ClaimStrings("groups")` succeeds, `TokenStrings("groups")` returns false, `Source("groups") == login.UserInfo` |
| Best-effort UserInfo | Set `issuer.Provider.UserInfo = login.UserInfoBestEffort` and omit `email` from both token and UserInfo | Callback succeeds with `Email == ""` and `Source("email") == login.Missing`; transport/HTTP/subject errors still fail |
| Wrong claim shape | Return `roles` as an array to an app that reads it with `ClaimKeys` | `ClaimKeys("roles")` returns false and admission denies the login |
| Claim overage | Return `_claim_names` / `_claim_sources` for a requested claim such as `groups` | Callback fails with `login.Denied`, `Reason: "claim_overage"`, `Field: "groups"` |
| Rejected account | Have your sign-in hook return an error | No authenticated cookie and no success redirect |

Never log the recorded Location, cookies or full callback on failure. The issuer is a test fixture for one registered client. Before deploying, also check the real provider's discovery values, callback registration, claims and proxy paths in your own staging environment.

See [contributing](../CONTRIBUTING.md) for database tests and CI commands.
