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
| **Independent OIDC** | [`login`](login), [`loginhttp`](loginhttp), [`store`](store) | Keep your existing users, sessions and permissions. Authkit verifies the browser callback and returns a verified identity to your code. |
| **Pluggable accounts** | [`account`](account), [`accountcli`](accountcli), [`accountmail`](accountmail), [`store`](store) | Snap together account, session, link, hasher and rate-limiter backends (built-in `store/sqlite`, `store/postgres`, `store/memory`, or custom). Set passwords from your CLI, or plug in a mailer for invitations and recovery. |
| **Both login methods** | [`loginhttp`](loginhttp), [`account`](account) | [Put password and OIDC accounts in one store](docs/cookbook/README.md#password-and-oidc-on-one-account-store) with shared sessions and permission checks. Your app decides who an OIDC identity may sign in as. Each account uses one login method. |

The OIDC packages never import `account`, `accountmail`, SQL drivers or session managers. `account` never imports `database/sql` or SQL drivers.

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
go get github.com/mr-karan/authkit/loginhttp@latest github.com/mr-karan/authkit/store/memory@latest
```

The following function mounts a public client on a standard `http.ServeMux`. Register the exact callback URL with your provider. For a confidential client, use `login.ClientSecretBasic(secret)` or `login.ClientSecretPost(secret)` as required by the provider.

```go
package web

import (
    "context"
    "net/http"

    "github.com/mr-karan/authkit/login"
    "github.com/mr-karan/authkit/loginhttp"
    "github.com/mr-karan/authkit/store/memory"
)

func Mount(ctx context.Context, mux *http.ServeMux, issuer, clientID string,
    signIn loginhttp.SignIn, failed loginhttp.Failed) error {
    store, err := memory.NewAttempts(1000)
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

## Add the pluggable account service

```sh
go get github.com/mr-karan/authkit/account@latest github.com/mr-karan/authkit/store/sqlite@latest
```

Apply the steps in `sqlite.AccountMigrations` or `postgres.AccountMigrations` in order through your application's migration process, and record how many ran. Later releases only append steps. The same SQL is in [store/sqlite/migrations](store/sqlite/migrations) and [store/postgres/migrations](store/postgres/migrations), with instructions in each step's header. On SQLite, step 2 rebuilds `authkit_users`: an existing populated table needs foreign keys off, and app views, triggers and indexes that name it are dropped and recreated in the same transaction. See [applying migrations](docs/cookbook/operations.md#apply-migrations). The steps create `authkit_users` and `authkit_sessions` on SQLite 3.35+ or PostgreSQL. Your program owns the `*sql.DB` and driver.

```go
package web

import (
    "database/sql"
    "net/http"

    "github.com/mr-karan/authkit/account"
    "github.com/mr-karan/authkit/store/sqlite"
)

func MountAccounts(mux *http.ServeMux, db *sql.DB, mail account.Mailer,
    reports http.Handler, onError func(error)) (*account.Service, error) {
    store, err := sqlite.NewAccounts(db)
    if err != nil {
        return nil, err
    }
    accounts, err := account.New(account.Config{
        Store:      store,
        Origin:     "https://reports.example.org",
        CookieName: "reports",
        Passwords:  true,
        Mailer:     mail, // nil without a relay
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

Call `accounts.Close()` after HTTP shutdown and before closing the database. `Passwords` enables password sign-in. Create accounts and set passwords with [`accountcli`](accountcli) or `accounts.CreateLocal`, with no mail server. Pass an [SMTP relay](docs/cookbook/passwords.md#connect-an-smtp-relay) from [`accountmail`](accountmail) to add email invitations and recovery. Leave both unset for OIDC-only sessions.

To add OIDC, pass `accounts.AdmitOIDC(admit)` as the `signIn` argument to `Mount` above. Your `admit` function decides whether a verified identity may sign in, under which username and with which role. The account service creates the account on first sign-in, refreshes its email, groups and role at each sign-in, and starts the same kind of session as a password login. The password form stays at `/auth/login` and SSO starts at `/auth/sso`. Supply `Config.Render` to show both on one page. See the [account cookbook](docs/cookbook) to bootstrap the first admin and [put both login methods on one account store](docs/cookbook/README.md#password-and-oidc-on-one-account-store).

## Packages

| Package | Use it for |
| --- | --- |
| [`account`](account) | Pluggable local and OIDC accounts, invites, password resets, browser sessions, app-wide roles, Argon2id hasher and audit events. |
| [`accountcli`](accountcli) | Account administration commands (`add`, `passwd`, `role`, `disable`, `list` and more) to mount as a subcommand of your app. |
| [`accountmail`](accountmail) | Plain-text account email delivery over mandatory TLS SMTP configured via `SMTPConfig`. |
| [`login`](login) | Provider configuration, OIDC authorization code flow, verified claims, generic `Claim`/`TokenClaim` helpers and failure classification. |
| [`loginhttp`](loginhttp) | Standard `net/http` handlers, pluggable start rate limiting and direct `Begin` and `Finish` integration. |
| [`ratelimit`](ratelimit) | Small `Limiter` interface and in-memory fixed-window default. |
| [`store/memory`](store/memory) | Zero-dependency in-memory account, standalone session, link and OIDC attempt stores. |
| [`store/sqlite`](store/sqlite) | SQLite 3.35+ account, session, link and OIDC attempt stores with embedded migrations. |
| [`store/postgres`](store/postgres) | PostgreSQL account, session, link and OIDC attempt stores with embedded migrations. |
| [`store/storetest`](store/storetest) | Reusable conformance test suites for account, session and attempt stores. |
| [`logintest`](logintest) | Loopback TLS identity provider for integration tests with PKCE, UserInfo and key rotation. |

The OIDC protocol layer builds on [go-oidc](https://github.com/coreos/go-oidc) and [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2). The runtime packages use standard `net/http` and leave SQL driver selection to the application.

## Scope

- **Per-app browser authentication.** Authkit verifies OIDC callbacks and optionally manages local accounts, browser sessions and global roles for one application database.
- **Application-owned authorization.** Resource ownership, workspace or tenant membership, account linking policies and last-admin safeguards belong in your app. For OIDC accounts, your app decides who is admitted and which role a provider's email or groups grant. Authkit stores that decision and the groups snapshot, and never assigns a role on its own. See [protecting a report after sign-in](docs/application-access.md).
- **No OAuth server, bearer middleware or RP-initiated logout.** Authkit never retains or exposes upstream ID or access tokens. CLI and API token issuance belong in your application (see [CLI and API access](docs/cli.md)). RP-initiated IdP logout (including `id_token_hint`, front-channel and back-channel logout) is permanently out of scope; applications destroy their own local session on logout.
- **Built-in account boundaries.** The optional `account` service manages one global role per account. Per-team, per-tenant and multi-role models, public self-registration, MFA, passkeys, multiple external identities per account and durable mail retries are permanently out of scope for `account`. Applications with per-team roles or their own database schema should compose [`login`](login), [`loginhttp`](loginhttp) and a [`store`](store) attempt backend directly. See [limits of the built-in service](docs/cookbook/operations.md#limits-of-the-built-in-service).

## Before deploying

- **Pick durable storage for multiple replicas.** One process can use `memory.NewAttempts` if losing unfinished OIDC logins on restart is acceptable. Multiple replicas need a shared [SQL attempt store](docs/storage.md). Authkit never applies migrations.
- **Lock down origin, TLS and headers.** Serve over HTTPS, enforce the public host at the edge, use a distinct cookie prefix or cookie name per app and preserve the browser `Origin` header on unsafe methods.
- **Rate-limit and clean up.** `loginhttp`'s `WithStartLimit` caps the total rate of OIDC starts per process. It limits load, not abuse: pair it with a per-IP limit at the edge. Schedule `store.Purge` for SQL attempt stores and `accounts.Purge` for the account service.
- **Keep secrets out of telemetry.** Exclude callback queries, cookies, request bodies, reset URLs and mail bodies from logs, traces and error reports.
- **Review the checklists.** Follow the [OIDC deployment checklist](docs/integration.md#deployment-checklist) for reverse proxies, claim provenance and session rotation, and the [account deployment checklist](docs/cookbook/operations.md) for limits, monitoring and rollout.

## Documentation

| Guide | Covers |
| --- | --- |
| [Account cookbook](docs/cookbook) | Mounting `account`, bootstrapping the first admin, and password and OIDC accounts in one store with your own pages. |
| [Passwords and email](docs/cookbook/passwords.md) | TLS SMTP setup, Argon2id policy, built-in forms and link redemption. |
| [Sessions and permissions](docs/cookbook/access.md) | Route guards, resource ownership queries, cookie rules and revocation. |
| [Account operations](docs/cookbook/operations.md) | Rate limits, monitoring, rollout, rollback and service boundaries. |
| [OIDC integration](docs/integration.md) | Provider settings, custom handlers, claim provenance, errors and deployment. |
| [Pending login storage](docs/storage.md) | Memory, SQLite and PostgreSQL stores, migrations and custom store contracts. |
| [Modular architecture](docs/modular-architecture.md) | Audit of hardcoded seams, interfaces, package layout and v0.4.0 upgrade notes. |
| [Testing](docs/testing.md) | Exercising callbacks, replay protection and key rotation with `logintest`. |
| [Application access](docs/application-access.md) and [CLI access](docs/cli.md) | Resource-level checks after sign-in and OAuth consent for native CLIs. |

## Versioning

Before `v1.0.0`, minor releases (`v0.x.0`) may include breaking API or schema changes, documented in the release notes. Patch releases (`v0.x.y`) are reserved for bug fixes, security fixes and backward-compatible additions. Pin a tagged release in `go.mod` and run your integration suite before upgrading.

See [contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
