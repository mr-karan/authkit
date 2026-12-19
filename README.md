# authkit

[![Test](https://github.com/mr-karan/authkit/actions/workflows/test.yml/badge.svg)](https://github.com/mr-karan/authkit/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mr-karan/authkit/login.svg)](https://pkg.go.dev/github.com/mr-karan/authkit/login)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8)](go.mod)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**authkit is a modular authentication toolkit for Go web apps.**

Use OpenID Connect with your own user store and sessions, or start with built-in accounts for password login, email invitations, password recovery and role-based access control. Everything runs inside your application.

[Quickstart](#quickstart) · [Account cookbook](docs/cookbook) · [OIDC guide](docs/integration.md) · [Storage](docs/storage.md) · [Testing](docs/testing.md) · [CLI and API access](docs/cli.md)

## Choose a path

**Pick the pieces you need. Keep control of your application.**

| What you need | Packages | How it works |
| --- | --- | --- |
| **Independent OIDC** | [`login`](login), [`loginhttp`](loginhttp), [`attempt`](attempt) | Keep your existing users, sessions and permissions. Authkit verifies the browser callback and returns a verified identity to your code. |
| **SQL-backed accounts** | [`account`](account), [`accountmail`](accountmail) | Use SQLite or PostgreSQL for accounts, Argon2id password hashes, browser sessions and app-wide roles. Plug in your own mailer or use the SMTP adapter. |
| **Both login methods** | [`loginhttp`](loginhttp), [`account`](account) | [Connect OIDC to accounts](docs/cookbook/README.md#add-oidc-to-the-same-application) for shared session and permission checks. Each account uses one login method. |

The OIDC packages never import `account`, `accountmail`, SQL drivers or session managers.

## Quickstart

Run either example from a checkout with Go 1.26 or later. Neither requires an identity provider or an SMTP server.

### Account lifecycle demo

```sh
go run ./examples/accounts
```

Open the admin invitation written to the temporary mailbox directory printed at startup. Set a password, sign in, invite a member, reset their password and check that the old session stops working. The [walkthrough](examples/accounts) uses in-memory SQLite and a private local inbox. No external email is sent.

### OIDC round trip

```sh
go test -v -run TestBrowserSignIn ./examples/web
```

The [browser test](examples/web/main_test.go) starts a loopback TLS issuer with [`logintest`](logintest), exchanges an authorization code with S256 PKCE, enforces email admission, starts an SCS session and signs out.

## Add OIDC to an existing server

```sh
go get github.com/mr-karan/authkit/loginhttp@latest github.com/mr-karan/authkit/attempt@latest
```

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
    mux.HandleFunc("GET /auth/sso", start)
    mux.HandleFunc("GET /auth/callback", callback)
    return nil
}
```

Open `/auth/sso?next=/reports`. The user signs in at the provider. When the browser returns, authkit validates the callback and binding cookie, exchanges the code with the stored PKCE verifier and verifies the signed ID token before calling `signIn`.

- **`signIn(w, r, id) error`** looks up the account with `id.ExternalID()`, applies admission rules and starts a fresh session. Set the session cookie only on success. Return nil to redirect to the checked destination.
- **`failed(w, r, err)`** writes the error response. It receives a typed `*login.Failure` for protocol errors or your original admission error.

Both handlers use `net/http`. To integrate with existing routes, custom error pages or audit hooks, call [Begin and Finish](docs/integration.md#keep-your-existing-handlers) directly. See [examples/web/main.go](examples/web/main.go) for a complete integration with SCS sessions and logout.

> [!IMPORTANT]
> A successful callback proves who signed in. Your app still decides whether that person can sign in and what they can do. Key accounts by issuer and subject with `id.ExternalID()`. Email addresses can change.

## Add the optional SQL account service

```sh
go get github.com/mr-karan/authkit/account@latest
```

Apply [account/schema.sql](account/schema.sql) (also exported as `account.Schema`) through your application's migration process. It creates `authkit_users` and `authkit_sessions` on SQLite 3.35+ or PostgreSQL. Your program owns the `*sql.DB` and driver.

```go
package web

import (
    "database/sql"
    "net/http"

    "github.com/mr-karan/authkit/account"
)

func MountAccounts(mux *http.ServeMux, db *sql.DB, mail account.Mailer,
    reports http.Handler, onError func(error)) (*account.Service, error) {
    accounts, err := account.New(account.Config{
        DB:         db,
        Origin:     "https://reports.example.org",
        CookieName: "reports",
        Mailer:     mail,
        OnError:    onError,
        Roles: map[string][]string{
            "viewer": {"reports.read"},
            "admin":  {"reports.read", "reports.edit", "accounts.invite.viewer"},
        },
    })
    if err != nil {
        return nil, err
    }

    mux.Handle("/auth/", accounts.Routes())
    mux.Handle("GET /reports", accounts.Require("reports.read", reports))
    if mail != nil {
        mux.Handle("/admin/invite", accounts.InviteHandler("viewer"))
    }
    return accounts, nil
}
```

Call `accounts.Close()` after HTTP shutdown and before closing the database. Pass an [SMTP relay](docs/cookbook/passwords.md#connect-an-smtp-relay) from [`accountmail`](accountmail) for password invitations and recovery, or leave `Mailer` nil for OIDC-only sessions.

To enable both methods, pre-provision OIDC subjects with `accounts.ProvisionOIDC` and pass `accounts.SignInOIDC` as the `signIn` argument to `Mount` above. The password form stays at `/auth/login` and SSO starts at `/auth/sso`. See the [account cookbook](docs/cookbook) to bootstrap the first admin and [connect both login methods](docs/cookbook/README.md#add-oidc-to-the-same-application).

## Packages

| Package | Use it for |
| --- | --- |
| [`account`](account) | Optional local and OIDC accounts, invites, password resets, browser sessions and app-wide roles. |
| [`accountmail`](accountmail) | Plain-text account email delivery over mandatory TLS SMTP. |
| [`login`](login) | Provider configuration, OIDC authorization code flow, verified claims and failure classification. |
| [`loginhttp`](loginhttp) | Standard `net/http` handlers and direct `Begin` and `Finish` integration. |
| [`attempt`](attempt) | One-time pending OIDC attempt stores backed by memory, SQLite or PostgreSQL. |
| [`logintest`](logintest) | Loopback TLS identity provider for integration tests with PKCE, UserInfo and key rotation. |

The OIDC protocol layer builds on [go-oidc](https://github.com/coreos/go-oidc) and [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2). The runtime packages use standard `net/http` and leave SQL driver selection to the application.

## Scope

- **Per-app browser authentication.** Authkit verifies OIDC callbacks and optionally manages local accounts, browser sessions and global roles for one application database.
- **Application-owned authorization.** Resource ownership, workspace or tenant membership, account linking policies and last-admin safeguards belong in your app. See [protecting a report after sign-in](docs/application-access.md).
- **No OAuth server, bearer middleware or RP-initiated logout.** Authkit never retains or exposes upstream ID or access tokens. CLI and API token issuance belong in your application (see [CLI and API access](docs/cli.md)). RP-initiated IdP logout (including `id_token_hint`, front-channel and back-channel logout) is permanently out of scope; applications destroy their own local session on logout.
- **Built-in account boundaries.** The optional `account` service manages one global role per account in its own schema. Per-team, per-tenant and multi-role models, public self-registration, MFA, passkeys, multiple external identities per account and durable mail retries are permanently out of scope for `account`. Applications with per-team roles or their own database schema should compose [`login`](login), [`loginhttp`](loginhttp) and [`attempt`](attempt) directly. See [limits of the built-in service](docs/cookbook/operations.md#limits-of-the-built-in-service).

## Before deploying

- **Pick durable storage for multiple replicas.** One process can use `attempt.NewMemory` if losing unfinished OIDC logins on restart is acceptable. Multiple replicas need a shared [SQL attempt store](docs/storage.md). Authkit never applies migrations.
- **Lock down origin, TLS and headers.** Serve over HTTPS, enforce the public host at the edge, use a distinct cookie prefix or cookie name per app and preserve the browser `Origin` header on unsafe methods.
- **Rate-limit and clean up.** Rate-limit login starts at the edge or proxy. Schedule `store.Purge` for SQL attempt stores and `accounts.Purge` for the account service.
- **Keep secrets out of telemetry.** Exclude callback queries, cookies, request bodies, reset URLs and mail bodies from logs, traces and error reports.
- **Review the checklists.** Follow the [OIDC deployment checklist](docs/integration.md#deployment-checklist) for reverse proxies, claim provenance and session rotation, and the [account deployment checklist](docs/cookbook/operations.md) for limits, monitoring and rollout.

## Documentation

| Guide | Covers |
| --- | --- |
| [Account cookbook](docs/cookbook) | Mounting `account`, bootstrapping the first admin and adding OIDC to the same app. |
| [Passwords and email](docs/cookbook/passwords.md) | TLS SMTP setup, Argon2id policy, built-in forms and link redemption. |
| [Sessions and permissions](docs/cookbook/access.md) | Route guards, resource ownership queries, cookie rules and revocation. |
| [Account operations](docs/cookbook/operations.md) | Rate limits, monitoring, rollout, rollback and service boundaries. |
| [OIDC integration](docs/integration.md) | Provider settings, custom handlers, claim provenance, errors and deployment. |
| [Pending login storage](docs/storage.md) | Memory, SQLite and PostgreSQL attempt stores and custom store contracts. |
| [Testing](docs/testing.md) | Exercising callbacks, replay protection and key rotation with `logintest`. |
| [Application access](docs/application-access.md) and [CLI access](docs/cli.md) | Resource-level checks after sign-in and OAuth consent for native CLIs. |

## Versioning

Before `v1.0.0`, minor releases (`v0.x.0`) may include breaking API or schema changes, documented in the release notes. Patch releases (`v0.x.y`) are reserved for bug fixes, security fixes and backward-compatible additions. Pin a tagged release in `go.mod` and run your integration suite before upgrading.

### Unreleased: v0.2.0

- `login.Failure` gains `Audiences []string`, the refused ID token `aud` values for `audience_invalid`. See [handle failures](docs/integration.md#handle-failures).
- Breaking: `Failure` is no longer comparable. Code that compares `Failure` values with `==` or uses `Failure` as a map key stops compiling, and comparing two `Failure` values held in interfaces panics. Compare the fields you need instead. `errors.As` and `errors.Is` work as before.

See [contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
