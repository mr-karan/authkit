# authkit

[![Test](https://github.com/mr-karan/authkit/actions/workflows/test.yml/badge.svg)](https://github.com/mr-karan/authkit/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mr-karan/authkit/login.svg)](https://pkg.go.dev/github.com/mr-karan/authkit/login)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8)](go.mod)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**OpenID Connect sign-in for Go web apps.** Register two handlers and give authkit a function that turns a verified identity into an application session.

Authkit handles provider discovery, authorization code exchange with PKCE, one-time browser state, ID token verification, and optional UserInfo lookup. You keep your router, user records, session manager, and permission checks.

[Run the example](examples/web) · [Integration guide](docs/integration.md) · [Storage](docs/storage.md) · [Testing](docs/testing.md) · [CLI and API access](docs/cli.md)

## Try it

Requires Go 1.26 or later.

```sh
go get github.com/mr-karan/authkit/loginhttp@latest github.com/mr-karan/authkit/attempt@latest
```

To see the entire round trip without setting up an identity provider, run the example's browser test from a checkout. It starts a local TLS issuer, exchanges a code, checks admission, and signs out.

```sh
go test -v -run TestBrowserSignIn ./examples/web
```

## Add sign-in to an existing server

The following function mounts a public client on a standard `http.ServeMux`. Register the exact callback URL with your provider. For a confidential client, use `login.ClientSecretBasic(secret)` or `login.ClientSecretPost(secret)` as required by the provider.

```go
package web

import (
    "context"
    "net/http"

    "github.com/mr-karan/authkit/attempt"
    "github.com/mr-karan/authkit/login"
    "github.com/mr-karan/authkit/loginhttp"
)

func Mount(ctx context.Context, mux *http.ServeMux, issuer, clientID string,
    signIn loginhttp.SignIn, failed loginhttp.Failed) error {
    store, err := attempt.NewMemory(1000)
    if err != nil {
        return err
    }

    client, err := login.New(ctx, login.Config{
        CookiePrefix: "reports",
        Providers: []login.Provider{{
            Key:          "work",
            Issuer:       issuer,
            ClientID:     clientID,
            Auth:         login.PublicClient(),
            CallbackURL:  "https://reports.example.org/auth/callback",
            Scopes:       []string{"email", "profile"},
            ReturnPrefix: "/reports",
            Fallback:     "/reports",
        }},
    }, store)
    if err != nil {
        return err
    }

    start, callback, err := loginhttp.New(client).Handlers("work", signIn, failed)
    if err != nil {
        return err
    }
    mux.HandleFunc("GET /auth/login", start)
    mux.HandleFunc("GET /auth/callback", callback)
    return nil
}
```

Open `/auth/login?next=/reports/42`. The user signs in at the provider. When the browser returns, authkit verifies the response before calling your `signIn` function.

- **`signIn(w, r, id) error`** looks up the account with `id.ExternalID()`, applies admission rules, and starts a fresh session. Set the session cookie only on success. Return nil to redirect to the checked destination.
- **`failed(w, r, err)`** writes the error response. It receives a typed `*login.Failure` for protocol errors or your original admission error.

Both handlers use `net/http`. If your app needs separate error pages, audit events, or a custom redirect, call [Begin and Finish](docs/integration.md#keep-your-existing-handlers) directly.

> [!IMPORTANT]
> A successful callback proves who signed in. Your app still decides whether the person can sign in and what they can do. Use the issuer and subject for account lookup. Email can change.

## What ships

| Package | Use it for |
| --- | --- |
| [login](login) | Configure providers, run the flow, read verified claims, and classify failures. |
| [loginhttp](loginhttp) | Mount HTTP handlers or integrate with existing routes. |
| [attempt](attempt) | Consume pending sign-ins exactly once using memory, SQLite, or PostgreSQL. |
| [logintest](logintest) | Test callbacks with a TLS issuer, signed tokens, PKCE, UserInfo, and signing-key rotation. |

The protocol code uses [go-oidc](https://github.com/coreos/go-oidc) and [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2). The runtime packages import no router, SQL driver, or session manager. The [example app](examples/web/main.go) uses SCS to show where application code takes over.

## Before deploying

- **One process** can use memory if losing unfinished logins on restart is acceptable. **Multiple replicas** need a shared [SQL attempt store](docs/storage.md). Authkit never applies migrations.
- Serve over HTTPS, restrict the public host, and rate-limit login starts. Exclude callback queries and cookies from logs.
- Read the [security and deployment notes](docs/integration.md#deployment-checklist), especially for reverse proxies, claim provenance, and session rotation.

The API is pre-1.0. Pin the module version you test. See [contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
