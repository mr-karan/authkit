# authkit

[![Test](https://github.com/mr-karan/authkit/actions/workflows/test.yml/badge.svg)](https://github.com/mr-karan/authkit/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mr-karan/authkit.svg)](https://pkg.go.dev/github.com/mr-karan/authkit)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8)](go.mod)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**authkit adds browser sign-in to a Go web app.**

Use OpenID Connect with your own users and sessions. Or add built-in accounts with password login, [passkeys](docs/cookbook/passkeys.md), email invitations, password recovery, and role checks. Everything runs inside your process. Authkit never runs a hosted service, an OAuth server, or your migrations.

[Quickstart](#quickstart) · [Account cookbook](docs/cookbook) · [OIDC guide](docs/integration.md) · [Storage](docs/storage.md) · [Testing](docs/testing.md) · [CLI and API access](docs/cli.md)

## Choose a path

Pick the packages you need. You can use OIDC without the account packages, or accounts without an identity provider.

| What you need | Packages | What authkit does |
| --- | --- | --- |
| Independent OIDC | [`login`](login), [`loginhttp`](loginhttp), and an attempt store from [`store`](store) | Verifies the provider callback and hands your code a verified `login.Identity`. Your app keeps its users, sessions, and permissions. |
| Pluggable accounts | [`account`](account), [`accounthttp`](accounthttp), [`accountcli`](accountcli), [`accountmail`](accountmail), and an account store from [`store`](store) | Stores accounts and sessions, serves the sign-in and recovery forms, and checks role actions. Set passwords from your CLI, or add an SMTP relay for invitations and resets. |
| Password and OIDC | All of the above | [Puts password and OIDC accounts in one store](docs/cookbook/README.md#password-and-oidc-on-one-account-store) with one session type and one set of permission checks. Your app decides who an OIDC identity may sign in as. Either account type can also use passkeys if enabled. |

`login` and `loginhttp` never import `account`, `accountmail`, SQL drivers, or session managers. `account` never imports `database/sql` or a SQL driver.

## Quickstart

The demos live in their own module under [`examples`](examples). Run them from a checkout with Go 1.26 or later. Neither demo needs an identity provider or an SMTP server.

### Account lifecycle demo

```sh
cd examples && go run ./accounts
```

The demo prints a temporary mailbox directory. Open the admin invitation in that directory and set a password. Then sign in, invite a member, reset the member's password, and check that the old session stops working. The [walkthrough](examples/accounts/README.md) uses in-memory SQLite and a local inbox. It sends no email.

### OIDC round trip

```sh
cd examples && go test -v -run TestBrowserSignIn ./web
```

The [browser test](examples/web/main_test.go) starts a loopback TLS issuer from [`logintest`](logintest). It exchanges an authorization code with S256 PKCE, admits one email address, starts a session, and signs out.

## Add OIDC to an existing server

```sh
go get github.com/mr-karan/authkit@latest
```

`Mount` registers a public client on a standard `http.ServeMux`. Register the exact callback URL with your provider. For a confidential client, set `Auth` to `login.ClientSecretBasic(secret)` or `login.ClientSecretPost(secret)`, whichever the provider requires.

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
	cfg := login.Config{
		Store:        store,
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
	}
	client, err := login.New(ctx, cfg)
	if err != nil {
		return err
	}
	web, err := loginhttp.New(loginhttp.Config{Client: client})
	if err != nil {
		return err
	}
	start, callback, err := web.Handlers("work", signIn, failed)
	if err != nil {
		return err
	}
	mux.HandleFunc("GET /auth/sso", start)
	mux.HandleFunc("GET /auth/callback", callback)
	return nil
}
```

Open `/auth/sso?next=/reports`. The user signs in at the provider. When the browser returns, authkit checks the callback and the binding cookie. It exchanges the code with the stored PKCE verifier and verifies the signed ID token. Then it calls `signIn`.

- `signIn(w, r, id) error` finds the account with `id.ExternalID()`, applies your admission rules, and starts a fresh session. Set the session cookie only on success. Return nil to redirect to the checked `next` path.
- `failed(w, r, err)` writes the error response. It receives a `*login.Failure` for a protocol error, or the error that `signIn` returned.

To limit sign-in starts, set `Limiter`, `Limit`, and `Window` in `loginhttp.Config`. To keep your own routes, error pages, or audit hooks, call [`Begin` and `Finish`](docs/integration.md#keep-your-existing-handlers) instead of `Handlers`. [examples/web/main.go](examples/web/main.go) shows a full integration with an application-owned session and sign-out.

> [!IMPORTANT]
> A successful callback proves who signed in. Your app still decides whether that person may sign in and what they can do. Key accounts by issuer and subject with `id.ExternalID()`. Email addresses can change.

### Handle failures

Every protocol error is a `*login.Failure`. `Stage` names the step that failed, such as `login.StageExchange`. `Reason` names the cause, such as `login.ReasonInvalidGrant`. Match the kind with `errors.Is` and one of four sentinels.

```go
package web

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/mr-karan/authkit/login"
)

func failed(w http.ResponseWriter, r *http.Request, err error) {
	var f *login.Failure
	if errors.As(err, &f) {
		slog.WarnContext(r.Context(), "sign-in failed",
			"stage", f.Stage, "reason", f.Reason, "provider", f.Provider)
	}
	switch {
	case errors.Is(err, login.ErrDenied):
		http.Error(w, "Start sign-in again", http.StatusBadRequest)
	case errors.Is(err, login.ErrLimited):
		http.Error(w, "Too many sign-in attempts", http.StatusTooManyRequests)
	case errors.Is(err, login.ErrUnavailable), errors.Is(err, login.ErrMisconfigured):
		http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
	default:
		http.Error(w, "Account not admitted", http.StatusForbidden)
	}
}
```

The default case handles admission errors from your `signIn`. A `*login.Failure` never holds a raw token, an upstream error body, or a client secret.

### Read claims

`Identity` holds the subject, issuer, and standard profile fields. List any other claim in `Provider.TokenClaims` or `Provider.UserInfoClaims` before you read it.

- `id.TokenString`, `id.TokenStrings`, and `id.TokenKeys` accept only claims from the signed ID token. `id.TokenKeys` reads groups or roles that a provider sends as a JSON object.
- `id.RawClaim` returns a copy of the raw JSON and its `login.Source`.
- `login.TokenClaim[T]` and `login.Claim[T]` decode a claim into a Go type.
- `id.VerifiedEmail` returns an address only when the provider marked it verified.

`Provider.SigningAlgorithms` defaults to `RS256`. It also accepts `ES256`, `ES384`, `PS256`, and `EdDSA`.

## Add pluggable accounts

```sh
go get github.com/mr-karan/authkit@latest
```

Apply `sqlite.AccountMigrations()` or `postgres.AccountMigrations()` through your own migration process. Each function returns a fresh copy of the ordered SQL steps. Run each step once, in order, and record how many ran. Later releases only append steps. On SQLite, step 2 rebuilds `authkit_users`. Read [apply migrations](docs/cookbook/operations.md#apply-migrations) before you run it on a populated table. The same SQL ships in [store/sqlite/migrations](store/sqlite/migrations) and [store/postgres/migrations](store/postgres/migrations). Your program owns the `*sql.DB` and the driver.

```go
package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/store/sqlite"
)

func MountAccounts(ctx context.Context, mux *http.ServeMux, db *sql.DB, mail account.Mailer,
	reports http.Handler) (*account.Service, *accounthttp.Web, error) {
	ready, err := sqlite.AccountsReady(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	if !ready {
		return nil, nil, errors.New("apply sqlite.AccountMigrations first")
	}
	store, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
	if err != nil {
		return nil, nil, err
	}
	accounts, err := account.New(account.Config{
		Store:      store,
		Origin:     "https://reports.example.org",
		CookieName: "reports",
		Passwords:  true,
		Mailer:     mail, // nil without a relay
		Roles: map[string][]string{
			"viewer": {"reports.read"},
			"admin":  {"reports.read", "accounts.invite.viewer"},
		},
	})
	if err != nil {
		return nil, nil, err
	}
	web, err := accounthttp.New(accounthttp.Config{Accounts: accounts})
	if err != nil {
		return nil, nil, err
	}
	guarded, err := web.Require("reports.read", reports)
	if err != nil {
		return nil, nil, errors.Join(err, web.Close())
	}
	mux.Handle("/auth/", web.Routes())
	mux.Handle("GET /reports", guarded)
	if mail != nil {
		invite, err := web.InviteHandler("viewer")
		if err != nil {
			return nil, nil, errors.Join(err, web.Close())
		}
		mux.Handle("/admin/invite", invite)
	}
	return accounts, web, nil
}
```

`account.Service` holds the account lifecycle and runs synchronously. It starts no goroutines and has no `Close` method. `Roles` is optional. A nil map accepts accounts without role checks and grants no actions. `Passwords` enables password sign-in. Create accounts and set passwords with [`accountcli`](accountcli) or `accounts.CreateLocal`. Neither needs a mail server. Pass an [SMTP relay](docs/cookbook/passwords.md#connect-an-smtp-relay) from [`accountmail`](accountmail) as `Mailer` to add invitations and recovery.

`accounthttp.Web` serves the forms under `/auth/`. `web.Require` and `web.InviteHandler` return an error for an action that no role grants or a disabled feature. They never panic. Form posts count per client address. Password attempts also count per username, in a separate limiter. With a `Mailer`, `accounthttp.New` starts one worker that sends reset mail off the request path. Stop it after the HTTP server and before you close the database.

```go
package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/mr-karan/authkit/accounthttp"
)

func Stop(ctx context.Context, srv *http.Server, web *accounthttp.Web, db *sql.DB) error {
	err := errors.Join(srv.Shutdown(ctx), web.Shutdown(ctx))
	return errors.Join(err, web.Close(), db.Close())
}
```

`web.Shutdown(ctx)` stops new reset requests and waits for queued mail. `web.Close()` cancels the work that is left. `Close` is safe to call after `Shutdown`.

### Add passkeys

Apply account migration 3 before upgrading. Set `Passkeys: &account.PasskeyConfig{DisplayName: "Reports"}` in the account configuration above. A signed-in local user can register a credential and then sign in without entering a username. The [passkey recipe](docs/cookbook/passkeys.md) covers browser calls, OIDC policy and recovery. Try the [accounts demo](examples/accounts) on localhost.

### Add OIDC to the same accounts

Pass `accounts.AdmitOIDC(admit)` as the `signIn` argument to `Mount`. Your `admit` function decides whether a verified identity may sign in, under which username, and with which role. Authkit stores that decision and never assigns a role by itself.

```go
package web

import (
	"context"
	"errors"
	"strings"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
)

var errNotAdmitted = errors.New("not admitted")

func admit(_ context.Context, id login.Identity) (account.Admission, error) {
	email, ok := id.VerifiedEmail()
	if !ok || !login.DomainIn(email, []string{"example.org"}) {
		return account.Admission{}, errNotAdmitted
	}
	name, _, _ := strings.Cut(email, "@")
	return account.Admission{Username: name, Email: email, Role: "viewer", Create: true}, nil
}
```

The account service creates the account on the first sign-in. At each later sign-in it refreshes the email, groups, and role, and starts the same session as a password login. The password form stays at `/auth/login`, and SSO starts at `/auth/sso`. Set `accounthttp.Config.Render` to show both on one page. The [account cookbook](docs/cookbook) shows how to bootstrap the first admin.

## Packages

| Package | Use it for |
| --- | --- |
| [`login`](login) | Provider configuration, the OIDC authorization code flow with PKCE, verified claims, and typed `*login.Failure` errors. |
| [`loginhttp`](loginhttp) | `net/http` handlers, an optional start limiter, and direct `Begin` and `Finish` calls. |
| [`logintest`](logintest) | A loopback TLS identity provider for integration tests, with PKCE, UserInfo, key rotation, and `Issuer.Identity`. |
| [`account`](account) | Local and OIDC accounts, invitations, password resets, browser sessions, global roles, an Argon2id hasher, and audit events. It defines the `Store`, `AccountTx`, `PasskeyStore`, `PasskeyTx`, `SessionStore`, `SessionTx`, and `SessionAuthenticator` interfaces. |
| [`accounthttp`](accounthttp) | Browser forms, passkey JSON endpoints, routes, `Require` and `RequireLogin` guards, the invitation form, per-client and per-username limits, and the reset mail worker. |
| [`accountcli`](accountcli) | Account commands (`add`, `passwd`, `role`, `disable`, `list`, and more) to mount as a subcommand of your app. |
| [`accountmail`](accountmail) | Plain-text account mail over mandatory TLS SMTP, configured with `accountmail.SMTPConfig`. |
| [`ratelimit`](ratelimit) | The `Limiter` interface and a fixed-window `Memory` limiter built on the standard library. `ratelimit.NewMemory(cfg)` returns `(*Memory, error)`. Keys spread over 64 locked shards by a `hash/maphash` seed per limiter, so a client cannot aim keys at one shard. A key at its limit is never evicted early, so a flood of new keys cannot reset it. |
| [`store/memory`](store/memory) | In-memory account, session, and attempt stores with no external storage dependencies. Account lookups by ID, username, email, OIDC identity, and link use map indexes. `Tx` undoes every write when the callback returns an error. |
| [`store/sqlite`](store/sqlite) | SQLite 3.35+ account, session, and attempt stores. `AccountMigrations()` and `AttemptMigrations()` return copies of the embedded steps. `NewAccounts` takes `AccountsConfig`, `NewAttempts` takes `AttemptsConfig`, and `AccountsReady` checks the schema. |
| [`store/postgres`](store/postgres) | The same API on PostgreSQL. Both SQL stores share queries in `internal/sqlstore`. |
| [`store/storetest`](store/storetest) | Conformance suites for account, session, and attempt stores. |

## Dependencies

Passkey verification uses [go-webauthn](https://github.com/go-webauthn/webauthn). The OIDC protocol code uses [go-oidc](https://github.com/coreos/go-oidc) and [x/oauth2](https://pkg.go.dev/golang.org/x/oauth2). `account` calls `golang.org/x/crypto/argon2` directly. `accountmail` uses `github.com/emersion/go-smtp` and `github.com/emersion/go-sasl`. `logintest` uses `github.com/go-jose/go-jose/v4` to sign test tokens.

The root [`go.mod`](go.mod) also lists `modernc.org/sqlite` and `github.com/jackc/pgx/v5`. Only the SQL store test suites import them. No library package imports a SQL driver, so your app picks its own.

The demos have their own [`examples/go.mod`](examples/go.mod), which points at the root module with a `replace` directive. The session manager used by the web demo stays out of the root module, while the accounts demo imports its SQLite driver there.

## Scope

- **Browser sign-in for one app.** Authkit verifies OIDC callbacks. It can also manage local accounts, browser sessions, and global roles in one application database.
- **Your app owns authorization.** Resource ownership, tenant membership, account linking, and last-admin safeguards belong in your app. For OIDC accounts, your app decides who is admitted and which role an email or group grants. See [protect a report after sign-in](docs/application-access.md).
- **No OAuth server, bearer middleware, or RP-initiated logout.** Authkit never keeps or exposes upstream ID or access tokens. CLI and API tokens belong in your app, as [CLI and API access](docs/cli.md) describes. Front-channel, back-channel, and `id_token_hint` logout are out of scope. Your app ends its own session at sign-out.
- **One global role per built-in account.** Per-team roles, multiple roles per account, public self-registration, MFA, several external identities per account, and durable mail retries are out of scope for `account`. Apps that need any of them compose `login`, `loginhttp`, and an attempt store directly. See [limits of the built-in service](docs/cookbook/operations.md#limits-of-the-built-in-service).

## Before deploying

- **Use shared storage for more than one replica.** A single process can use `memory.NewAttempts` if a restart may drop unfinished OIDC logins. Several replicas need a [SQL attempt store](docs/storage.md). Authkit never applies migrations.
- **Lock down the origin, TLS, and headers.** Serve over HTTPS and enforce the public host at the edge. Give each app its own cookie prefix and cookie name. Forward the browser `Origin` header on unsafe methods.
- **Limit and clean up.** The `loginhttp.Config` limiter caps OIDC starts. Add a per-IP limit at the edge as well. Schedule `Purge` on the SQL attempt store and `accounts.Purge` for the account service.
- **Keep secrets out of telemetry.** Leave callback queries, cookies, request bodies, reset URLs, and mail bodies out of logs, traces, and error reports.
- **Review the checklists.** Follow the [OIDC deployment checklist](docs/integration.md#deployment-checklist) and the [account operations guide](docs/cookbook/operations.md).

## Documentation

| Guide | Covers |
| --- | --- |
| [Account cookbook](docs/cookbook) | Mounting `account` and `accounthttp`, the first admin, and password and OIDC accounts in one store. |
| [Passwords and email](docs/cookbook/passwords.md) | SMTP setup, the Argon2id policy, the built-in forms, and link redemption. |
| [Sessions and permissions](docs/cookbook/access.md) | Route guards, resource ownership queries, cookie rules, and revocation. |
| [Account operations](docs/cookbook/operations.md) | Migrations, rate limits, monitoring, rollout, and rollback. |
| [OIDC integration](docs/integration.md) | Provider settings, custom handlers, claim sources, errors, and deployment. |
| [Storage](docs/storage.md) | Memory, SQLite, and PostgreSQL stores, migrations, and custom store contracts. |
| [Modular architecture](docs/modular-architecture.md) | Package seams, interfaces, dependency rules, and upgrade notes. |
| [Testing](docs/testing.md) | Callbacks, replay protection, and key rotation with `logintest`. |
| [Application access](docs/application-access.md) and [CLI access](docs/cli.md) | Resource checks after sign-in, and OAuth consent for native CLIs. |

## Versioning

`v0.5.0` is a pre-1.0 release. Before `v1.0.0`, a minor release (`v0.x.0`) may break the API or the schema, and its release notes say how. A patch release (`v0.x.y`) holds only bug fixes, security fixes, and backward-compatible additions. Pin a tagged release in `go.mod` and run your integration suite before you upgrade.

See [contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
