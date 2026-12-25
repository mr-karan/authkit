# Modular architecture

This document describes the package layout of authkit `v0.5` and the contracts between its packages. It then lists every breaking change from `v0.4` to `v0.5` with the code to change. The last section keeps the `v0.3.0` to `v0.4.0` changes for history.

## Design principles

1. **Small interfaces owned by consumers.** Add an interface only where a second implementation is useful. Clocks, ID generators, renderers, and HTTP handlers stay plain Go functions or standard library types.
2. **One-way dependencies.** Store packages import `account` and `login`. `account` never imports `database/sql`, SQL migrations, or drivers.
3. **Minimal background work.** `account`, `ratelimit`, and the stores run every operation on the caller's goroutine. `login` runs OIDC discovery in a background goroutine bounded by `Timeout` (in both eager `New` and `LazyDiscovery`), so a canceled caller stops waiting while shared discovery completes. Only `accounthttp` starts a worker, and only when password recovery is on.
4. **No security regressions.** Atomic session rotation on combined `SessionTx` stores, post-write revision rechecks on split session stores, revision-checked revocation, single-use link redemption, bounded timing-safe password checks, and claim provenance hold across every seam.
5. **Schema compatibility.** Released migration files remain unchanged. Apply [account step 3](cookbook/operations.md#apply-migrations) for the passkey tables.

## Package layout

```text
authkit/
├── login/           # OIDC browser flow, Identity, AttemptStore, Failure, Claim[T], TokenClaim[T]
├── loginhttp/       # net/http adapter for login.Client, with an optional start limiter
├── logintest/       # Loopback TLS test issuer with selectable signing algorithm
├── ratelimit/       # Limiter interface and the sharded in-memory default
├── account/         # Service, Store, AccountTx, SessionStore, PasswordHasher, Mailer, Argon2id
├── accounthttp/     # Browser forms, Require, RequireLogin, InviteHandler, Page, DefaultRender, reset queue
├── accountcli/      # Admin commands over *account.Service
├── accountmail/     # SMTP Mailer configured by SMTPConfig
├── store/
│   ├── memory/      # In-memory Accounts, Sessions, and Attempts
│   ├── sqlite/      # SQLite 3.35+ Accounts and Attempts, AccountMigrations(), AttemptMigrations()
│   ├── postgres/    # PostgreSQL Accounts and Attempts, AccountMigrations(), AttemptMigrations()
│   └── storetest/   # Conformance suites TestAccounts, TestSessions, TestAttempts
├── internal/
│   └── sqlstore/    # SQL shared by store/sqlite and store/postgres
└── examples/        # Separate module with its own go.mod
    ├── web/         # OIDC with SCS sessions and store/memory
    └── accounts/    # Passwords, passkeys and OIDC with store/sqlite
```

### Dependency rules

The arrows below point from a package to the authkit packages it imports. `go list -f '{{.Imports}}' ./...` regenerates them.

```text
login        ──> (go-oidc, oauth2)
loginhttp    ──> login, ratelimit
logintest    ──> login
ratelimit    ──> standard library only
account      ──> login, loginhttp, golang.org/x/crypto/argon2
accounthttp  ──> account, login, ratelimit
accountcli   ──> account, login
accountmail  ──> account, go-smtp
store/memory ──> account, login
store/sqlite ──> account, login, internal/sqlstore
store/postgres ─> account, login, internal/sqlstore
store/storetest ─> account, login
```

- `account` imports no `database/sql` package and no SQL driver. It imports `loginhttp` only for the `loginhttp.SignIn` type that `AdmitOIDC` returns.
- `account` has no HTTP form code. `accounthttp` holds it, so an app that uses only `accountcli` or its own handlers never compiles the forms.
- `store/sqlite` and `store/postgres` take an application-owned `*sql.DB`, so the app picks the driver, pool limits, and migration runner.
- The root module requires no session library. `examples/go.mod` requires `github.com/alexedwards/scs/v2` and `modernc.org/sqlite` for the examples, and points at the checkout with a `replace` directive.

## Core contracts

### Pending logins

```go
type AttemptStore interface {
	Put(ctx context.Context, key [32]byte, a Attempt, now time.Time) error
	Take(ctx context.Context, key [32]byte, now time.Time) (Attempt, bool, error)
}
```

`login.Config.Store` holds the store. `Put` never overwrites a live key and returns `login.ErrFull` at capacity. `Take` removes and returns a record in one atomic step, and only while its expiry is after `now`.

### Accounts

```go
type Store interface {
	Get(ctx context.Context, by Lookup) (StoredUser, error)
	List(ctx context.Context) ([]StoredUser, error)
	Tx(ctx context.Context, fn func(AccountTx) error) error
}

type AccountTx interface {
	Get(ctx context.Context, by Lookup) (StoredUser, error)
	Create(ctx context.Context, u StoredUser) error
	Update(ctx context.Context, u StoredUser) error
	Delete(ctx context.Context, id string) error
	PurgeLinks(ctx context.Context, now time.Time) error
}
```

`StoredUser` is the whole persisted account. It carries the pending link as `Link PendingLink` and the reset cooldown as `ResetAfter`. `Lookup` selects one key: `ID`, `Username`, `Email`, `Issuer` with `Subject`, or `LinkDigest`. `Tx` commits only when `fn` returns nil and rolls back every write on an error or a panic. `account.Service` builds every change as a read, a check, and an `Update` inside one `Tx`. A store therefore holds no business rules. Link redemption, revision bumps, and role checks live in `account` and run the same way on every backend.

### Sessions

```go
type SessionStore interface {
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, digest string, now time.Time) (Session, error)
	DeleteSession(ctx context.Context, digest string) (userID string, err error)
	DeleteUserSessions(ctx context.Context, userID string) error
	PurgeSessions(ctx context.Context, now time.Time) error
}

type SessionTx interface {
	CreateSession(ctx context.Context, s Session) error
	DeleteSession(ctx context.Context, digest string) (userID string, err error)
	DeleteUserSessions(ctx context.Context, userID string) error
	PurgeStaleSessions(ctx context.Context, now time.Time) error
}

type SessionAuthenticator interface {
	AuthenticateSession(ctx context.Context, digest string, now time.Time) (StoredUser, error)
}
```

[Passkey support](cookbook/passkeys.md) adds optional `PasskeyStore` and `PasskeyTx` interfaces. WebAuthn verification lives in `account`. The OIDC packages have no WebAuthn dependency.

With `account.Config.Sessions` nil, `Store` must implement `SessionStore`. The service then checks two optional interfaces. When the `AccountTx` also implements `SessionTx`, a sign-in reads the account, creates the session, and deletes the replaced session in one transaction. When the store implements `SessionAuthenticator`, a request resolves its session and account in one read. A non-nil `Config.Sessions` is always a separate store. The service then uses plain reads and writes, rechecks the account revision after it creates a session, and purges only expired sessions.

### Passwords, mail, and limits

- `account.PasswordHasher` has `Hash` and `Verify`. An implementation bounds its own concurrency, returns `ctx.Err()` when the context ends first, and returns `account.ErrUnavailable` when it is full. `account.NewArgon2id` is the default.
- `account.Mailer` has one method, `Send(context.Context, Message) error`. `Config.FormatMail` can rewrite the subject and body. The service always sets `Message.To` itself.
- `ratelimit.Limiter` has one method, `Allow(ctx, key, limit, window)`. A caller fails closed on an error. `loginhttp` and `accounthttp` both take one.

### Security invariants

- **Revocation on split stores.** With a separate `SessionStore`, each request loads the session, then the account, and refuses it unless the account is enabled and its revision equals the session revision. After a sign-in creates a session, the service reads the account again. If the account was disabled or its revision changed, it deletes the new session and refuses the sign-in with `ReasonChanged`.
- **Single-use links.** Redemption reads the account by `LinkDigest` and checks the kind, expiry, disabled flag, and account state inside one `Tx`. It then clears `Link` and writes the new hash in the same `Update`. The password is hashed before the transaction starts, so no transaction stays open across Argon2id.
- **No error leakage.** Stores return `account.ErrNotFound` and `account.ErrConflict`. The service maps every other storage error to `account.ErrUnavailable`, except `context.Canceled` and `context.DeadlineExceeded`, which pass through. Driver text, SQL, and bind values never reach the caller.
- **Timing-safe password checks.** For an unknown username, the service still calls `Hasher.Verify` against a dummy hash made at startup by the configured hasher.
- **Fail-closed limits.** A limiter error refuses a password form with 503. The forgot form still returns its generic 202 and reports `account.ErrUnavailable` to `OnError`, so the response never reveals limiter state. `loginhttp` refuses the start with `login.Unavailable` and creates no attempt. Limiter keys hold SHA-256 digests of usernames or caller-chosen client keys, never passwords or tokens.

## Breaking API changes (v0.4 -> v0.5)

Every change below is a compile error or a changed default. The SQL schema and migration files did not change, so no data migration is needed.

### 1. `login.New` reads the attempt store from `Config`

Before (`v0.4`):

```go
client, err := login.New(ctx, cfg, attempts)
```

After (`v0.5`):

```go
cfg.Store = attempts
client, err := login.New(ctx, cfg)
```

### 2. `login.Failure` uses typed stage and reason values

`Failure.Stage` is now a `login.Stage` and `Failure.Reason` is a `login.Reason`, each with exported constants. Four sentinels match a failure by kind with `errors.Is`.

Before (`v0.4`):

```go
var f *login.Failure
if errors.As(err, &f) && f.Kind == login.Limited && f.Reason == "rate_limited" {
	retryLater(w)
}
```

After (`v0.5`):

```go
var f *login.Failure
if errors.Is(err, login.ErrLimited) && errors.As(err, &f) && f.Reason == login.ReasonRateLimited {
	retryLater(w)
}
```

A comparison with an untyped string constant still compiles. A comparison with a `string` variable, or a `map[string]...` lookup keyed by `f.Reason`, needs a conversion such as `string(f.Reason)`. The sentinels are `login.ErrDenied`, `login.ErrLimited`, `login.ErrUnavailable`, and `login.ErrMisconfigured`.

### 3. `Identity.Claims` is replaced by `Identity.RawClaim`

Before (`v0.4`):

```go
raw, ok := id.Claims["roles"]
```

After (`v0.5`):

```go
raw, source, ok := id.RawClaim("roles")
```

`RawClaim` returns a copy, so a caller can no longer change the identity's claims. It also returns the `login.Source`. `login.Claim[T]`, `login.TokenClaim[T]`, and the string helpers are unchanged. Tests for admission hooks can build a verified identity with claims through `logintest.Issuer.Identity`.

### 4. `loginhttp.New` takes a `loginhttp.Config`

The builder methods `WithStartLimit`, `WithRateLimiter`, and `WithClock` are gone. The token bucket from `WithStartLimit` is replaced by a fixed window from any `ratelimit.Limiter`. Set the limiter's clock with `ratelimit.MemoryConfig.Now`.

Before (`v0.4`):

```go
start, callback, err := loginhttp.New(client).WithStartLimit(10, 50).
	Handlers("work", signIn, failed)
```

After (`v0.5`):

```go
limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{})
if err != nil {
	return err
}
web, err := loginhttp.New(loginhttp.Config{
	Client: client, Limiter: limiter, Limit: 50, Window: time.Minute,
})
if err != nil {
	return err
}
start, callback, err := web.Handlers("work", signIn, failed)
```

`loginhttp.New` returns an error for a nil `Client` and for a limiter without a positive `Limit` and `Window`. `ClientKey` gives each client its own window.

### 5. `ratelimit.NewMemory` returns an error

Before (`v0.4`):

```go
limiter := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: 8192})
```

After (`v0.5`):

```go
limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: 8192})
if err != nil {
	return err
}
```

A negative `MaxKeys` is an error. `MaxKeys` is rounded up to a multiple of 64 and split over 64 shards. Each `Memory` seeds a `hash/maphash` hash, so a client cannot aim its keys at one shard. A full shard replaces its oldest key that has not reached its limit, and never replaces a limited key before its window ends.

### 6. Browser forms and access checks move to `accounthttp`

`account` no longer serves HTTP forms. Create an `accounthttp.Web` from the service.

Before (`v0.4`):

```go
accounts, err := account.New(account.Config{
	Store: store, Origin: origin, CookieName: "reports", Passwords: true, Mailer: mail,
	Roles: roles, Fallback: "/reports", Render: render,
})
if err != nil {
	return err
}
defer accounts.Close()
mux.Handle("/auth/", accounts.Routes())
mux.Handle("GET /reports", accounts.Require("reports.read", reports))
mux.Handle("/admin/invite", accounts.InviteHandler("viewer"))
```

After (`v0.5`):

```go
accounts, err := account.New(account.Config{
	Store: store, Origin: origin, CookieName: "reports", Passwords: true, Mailer: mail,
	Roles: roles,
})
if err != nil {
	return err
}
web, err := accounthttp.New(accounthttp.Config{
	Accounts: accounts, Fallback: "/reports", Render: render,
})
if err != nil {
	return err
}
defer web.Close()
protected, err := web.Require("reports.read", reports)
if err != nil {
	return err
}
invite, err := web.InviteHandler("viewer")
if err != nil {
	return err
}
mux.Handle("/auth/", web.Routes())
mux.Handle("GET /reports", protected)
mux.Handle("/admin/invite", invite)
```

| `v0.4` | `v0.5` |
| --- | --- |
| `account.Config.ReturnPrefix`, `Fallback`, `AfterLogout`, `Render`, `Limits` | Same fields on `accounthttp.Config` |
| `account.Config.OnError` (mail worker and reset errors) | `account.Config.OnError` receives password change notice failures. `accounthttp.Config.OnError` receives throttled, dropped, and failed reset requests. |
| `account.Page`, `account.PageKind`, `account.PageLogin` and the other page kinds | `accounthttp.Page`, `accounthttp.PageKind`, `accounthttp.PageLogin` and the other page kinds |
| `account.DefaultRender` | `accounthttp.DefaultRender` |
| `account.RateLimits` | `accounthttp.RateLimits`, with a new `UsernameLimiter` field |
| `Service.Routes()` | `Web.Routes()` |
| `Service.Handler(kind) http.Handler` | `Web.Handler(kind) (http.Handler, error)` |
| `Service.InviteHandler(role) http.Handler` | `Web.InviteHandler(role) (http.Handler, error)` |
| `Service.Require(action, next) http.Handler` | `Web.Require(action, next) (http.Handler, error)` |
| `Service.RequireLogin(next)` | `Web.RequireLogin(next)` |
| `Service.Close()` | `Web.Shutdown(ctx)` to drain, or `Web.Close()` to drop queued resets |

`Service.Protect` and `Service.Authenticate` stay on `account.Service`. `Web.Protect` calls `Service.Protect`.

`accounthttp.RateLimits` now has two limiters. `Limiter` counts form submissions per client. `UsernameLimiter` counts login attempts per username. A nil `UsernameLimiter` shares a set `Limiter`. With neither set, each gets its own `ratelimit.NewMemory`, so a flood of one key type cannot evict the other.

### 7. `account.Service` starts no goroutines

`Service.Close` is gone because the service has nothing to stop. Mail moved onto the caller's goroutine.

Before (`v0.4`):

```go
accounts.RequestReset(email)
```

After (`v0.5`):

```go
if err := accounts.RequestReset(ctx, email); err != nil {
	report(err)
}
```

- `RequestReset(ctx, email)` sends the mail before it returns. It returns nil for an ineligible address, so the caller still gives every browser the same response. The `/auth/forgot` form puts requests on the `accounthttp.Web` queue, which holds 64 requests and gives each one 20 seconds.
- `ChangePassword`, `ResetPassword`, and `SetPassword` send the password change notice before they return. A failed notice goes to `account.Config.OnError` and does not undo the change.
- A send returns `ctx.Err()` when the context ends, and `account.ErrDelivery` for a relay failure.

### 8. `account.Store` is a transaction primitive

The eleven-method `Store`, the `LinkStore` and `AtomicSessionStore` interfaces, and the `OIDCUpdate` type are gone. A custom store now implements `Get`, `List`, and `Tx`. See [storage](storage.md#writing-another-store).

| `v0.4` | `v0.5` |
| --- | --- |
| `Store.GetByID`, `GetByUsername`, `GetByOIDC` | `Store.Get` with an `account.Lookup` |
| `Store.Create`, `UpdateOIDC`, `SetRole`, `SetDisabled`, `BumpRevision`, `SetPassword`, `Delete` | `AccountTx.Create`, `Update`, and `Delete` inside `Store.Tx` |
| `LinkStore` methods | `StoredUser.Link`, `StoredUser.ResetAfter`, and `Lookup.LinkDigest`, written with `AccountTx.Update` |
| `LinkStore.PurgeLinks` | `AccountTx.PurgeLinks` |
| `AtomicSessionStore.AuthenticateSession` | `account.SessionAuthenticator` |
| `AtomicSessionStore.StartSession` | `account.SessionTx` on the `AccountTx` |
| `AtomicSessionStore.PurgeStaleSessions` | `SessionTx.PurgeStaleSessions` |

`account.Config.Sessions` set to a non-nil store now always means a separate store, even when it is the same value as `Store`. Leave it nil to use the combined path.

`store/memory` keeps secondary indexes by username, email, OIDC identity, and link digest, so each lookup is one map read. Its `Tx` records an undo step per write and replays them in reverse order on an error or a panic.

### 9. SQL store constructors take config structs, and migrations are functions

Before (`v0.4`):

```go
accounts, err := sqlite.NewAccounts(db, sqlite.WithReadDB(readDB))
attempts, err := sqlite.NewAttempts(db, 1000)
for _, step := range sqlite.AccountMigrations {
	apply(step)
}
```

After (`v0.5`):

```go
accounts, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db, ReadDB: readDB})
attempts, err := sqlite.NewAttempts(sqlite.AttemptsConfig{DB: db, Capacity: 1000})
for _, step := range sqlite.AccountMigrations() {
	apply(step)
}
```

`store/postgres` changed the same way. `AccountMigrations()` and `AttemptMigrations()` return a fresh copy on every call, so a caller cannot change the embedded steps. `sqlite.AccountOption` and `sqlite.WithReadDB` are gone, as are their `postgres` twins. `store/memory` constructors did not change.

### 10. Argon2id defaults and errors

`account.NewArgon2id` now calls `golang.org/x/crypto/argon2` directly, and the root module no longer requires `github.com/alexedwards/argon2id`. Stored PHC hashes verify unchanged.

| Setting | `v0.4` | `v0.5` |
| --- | --- | --- |
| `MaxConcurrent` default | 2 | `GOMAXPROCS`, clamped to 2 through 4 |
| `MaxQueue` | none | New field. Default `4*MaxConcurrent`. A caller beyond it gets `account.ErrUnavailable`. |
| Context ends while waiting | `account.ErrUnavailable` | `ctx.Err()` |

A custom `PasswordHasher` must also return `ctx.Err()` when the context ends first. The service passes `context.Canceled` and `context.DeadlineExceeded` through to the caller.

### 11. Stricter ports in origins and endpoints

`account.ParseOrigin`, `account.Config.Origin`, `login.Provider.Issuer`, `login.Provider.CallbackURL`, and every discovered endpoint accept an explicit port only as a decimal from 1 to 65535 with no leading zero. A configuration such as `https://id.example.org:0443` now fails at startup.

### 12. The examples are a separate module

`examples/go.mod` holds the example dependencies, so the root module no longer requires `github.com/alexedwards/scs/v2`.

Before (`v0.4`):

```sh
go run ./examples/accounts
```

After (`v0.5`):

```sh
cd examples && go run ./accounts
```

### Other changes

These changes compile without edits.

- `account.Config.Roles` is optional. A nil map turns off role checks and grants no actions. `accountcli add` then works without `--role`.
- `login.Provider.SigningAlgorithms` accepts `ES384`, `PS256`, and `EdDSA` beside `RS256` and `ES256`. `logintest.Issuer.SetAlgorithm` tests each of them.
- With `LazyDiscovery`, a caller whose context ends stops waiting, and the shared discovery request keeps running until `Config.Timeout`.
- New since `v0.4.0`: `login.UserInfoBestEffort`, `Identity.TokenKeys`, `sqlite.AccountsReady`, `postgres.AccountsReady`, `account.RefusedError`, `accountcli.Error`, `account.NormalizeEmail`, `account.NormalizeUsername`, `account.ValidGroup`, and `account.ParseOrigin`.
- `accountmail.SMTP.Send` wraps `ctx.Err()` with `account.ErrDelivery` when the context ends.
- `storetest.TestAccounts` checks `Tx` rollback on an error and on a panic, and the optional `SessionTx` and `SessionAuthenticator`.

## Historical changes (v0.3.0 -> v0.4.0)

`v0.4.0` moved storage behind interfaces and split it into the `store/*` packages. The snippets in this section show `v0.4.0` APIs. [Breaking API changes (v0.4 -> v0.5)](#breaking-api-changes-v04---v05) gives the current form of each one.

### Breaking API changes (v0.3.0 -> v0.4.0)

All database schemas and migration SQL stayed unchanged. Only Go APIs moved.

#### Account database handles moved behind `Config.Store`

Before (`v0.3.0`):

```go
account.New(account.Config{
	DB:     db,
	ReadDB: readDB,
	// ...
})
```

After (`v0.4.0`):

```go
st, err := sqlite.NewAccounts(db, sqlite.WithReadDB(readDB))
// or: postgres.NewAccounts(db, postgres.WithReadDB(readDB))
// or: memory.NewAccounts()
account.New(account.Config{
	Store: st,
	// ...
})
```

#### Migrations moved to store packages

| Before (`v0.3.0`) | After (`v0.4.0`) |
| --- | --- |
| `account.SQLiteMigrations` | `sqlite.AccountMigrations` |
| `account.PostgresMigrations` | `postgres.AccountMigrations` |
| `attempt.SQLiteSchema` | `sqlite.AttemptMigrations`, a one-element `[]string` |
| `attempt.PostgresSchema` | `postgres.AttemptMigrations`, a one-element `[]string` |

#### The `attempt` package moved into `store/*`

| Before (`v0.3.0`) | After (`v0.4.0`) |
| --- | --- |
| `attempt.NewMemory(cap)` | `memory.NewAttempts(cap)` |
| `attempt.NewSQLite(db, cap)` | `sqlite.NewAttempts(db, cap)` |
| `attempt.NewPostgres(db, cap)` | `postgres.NewAttempts(db, cap)` |

`v0.4.0` removed the `attempt/` package with no deprecated aliases.

#### `accountmail.NewSMTP` switched to `SMTPConfig`

Before (`v0.3.0`):

```go
accountmail.NewSMTP(addr, from, username, password, implicitTLS)
```

After (`v0.4.0`):

```go
accountmail.NewSMTP(accountmail.SMTPConfig{
	Addr:        addr,
	From:        from,
	Username:    username,
	Password:    password,
	ImplicitTLS: implicitTLS,
	// Optional: Timeout (default 15s), RootCAs, Now
})
```

`v0.4.0` kept no positional constructor.
