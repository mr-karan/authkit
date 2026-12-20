# Modular architecture design

This document audits every hardcoded choice in authkit `v0.3.0` (`ef01e20`) and proposes a modular, pluggable layout for `v0.4.0`. The goal is to let applications snap together only the pieces they need behind small Go interfaces while keeping the default setup a single call with production-safe defaults.

## Design principles

1. **Small interfaces owned by consumers.** Only introduce an interface where a second implementation is genuinely useful. Keep clocks, ID generators, renderers, and HTTP handlers as plain Go functions or standard library types.
2. **One-way dependencies.** Store implementations import `account` and `login`; `account` never imports `database/sql`, SQL migrations, or drivers.
3. **Zero security regressions.** Atomic session rotation, revision-checked instant revocation, single-use conditional link redemption, bounded timing-safe password verification, and claim provenance invariants stay intact across every seam.
4. **Schema compatibility.** SQLite and PostgreSQL table schemas and migration steps stay byte-for-byte identical to `v0.3.0`, so existing deployments perform zero data migrations.

## 1. Audit of hardcoded choices

| Area | Where it lives today (`v0.3.0`) | Proposed seam | Default implementation |
| --- | --- | --- | --- |
| **DB engine & driver** | `account/account.go:81,87` (`Config.DB`, `Config.ReadDB`), `attempt/sql.go` (`postgres bool`), root `go.mod` (`modernc.org/sqlite`, `pgx/v5` in tests and examples) | `account.Store`, `account.SessionStore`, `account.LinkStore`, `login.AttemptStore`. SQL stores accept `*sql.DB` (caller owns driver); memory stores need no DB. | `store/sqlite`, `store/postgres`, `store/memory` |
| **SQL dialect** | `$1` placeholders, `RETURNING`, `ON CONFLICT ... DO UPDATE`, `INTEGER` booleans, JSON `oidc_groups` across 26 SQL queries and 2 transactions in `account/{account,admin,admit,mail,password,session}.go`; `BEGIN IMMEDIATE` vs `FOR UPDATE` in `attempt/sql.go` | Encapsulated inside `store/sqlite` and `store/postgres` behind `account.Store`, `SessionStore`, `LinkStore`, and `login.AttemptStore`. `account` drops `database/sql`. | `store/sqlite` (SQLite 3.35+), `store/postgres` (PostgreSQL) |
| **Migrations** | `account/migrations/{sqlite,postgres}/*.sql` embedded in `account` (`account.SQLiteMigrations`, `account.PostgresMigrations`); `attempt/{sqlite,postgres}.sql` in `attempt` | Owned by each store package: `sqlite.AccountMigrations`, `sqlite.AttemptMigrations`, `postgres.AccountMigrations`, `postgres.AttemptMigrations`. Same SQL steps as `v0.3.0`; applications still execute migrations themselves. | Embedded `[]string` in `store/sqlite` and `store/postgres` |
| **Account, session & token storage** | All 28 SQL/transaction calls in `account/` couple users, sessions, and one-time links to one `*sql.DB`; `login.AttemptStore` already exists (`login/login.go:44`) | Two independently swappable storage seams plus one capability interface: `Store` (accounts), `SessionStore` (browser sessions, optional — defaults to `Store` if implemented; `PurgeSessions` is expiry-only), and `LinkStore` (invite/reset tokens, optional capability on `Store` required only when `Mailer != nil` so link mutations stay atomic with user state). Optional `AtomicSessionStore` keeps single-query JOIN reads, single-transaction rotation, and revision-aware `PurgeStaleSessions` when `Store` and `Sessions` refer to the same backend. `login.AttemptStore` stays unchanged. | `store/sqlite`, `store/postgres`, and `store/memory` each implement all account interfaces plus `NewAttempts`; `store/memory` also exports standalone `memory.NewSessions()` |
| **Mailer & email composition** | `account.Mailer` (`account/mail.go:22`) is already a 1-method interface; plain-text subjects/bodies and `/auth/invite#` / `/auth/reset#` URLs hardcoded in `account/mail.go:61,102,129`; queue size `64` (`account/account.go:222`), `20s` timeout (`account/mail.go:58`), `7d`/`30m`/`5m` TTLs (`account/mail.go:83,119,120`); `accountmail/smtp.go:41,54,26` hardcodes positional args, `15s` timeout, and unexported `roots` | Keep `account.Mailer` (`Send(context.Context, Message) error`). Add optional `Config.FormatMail func(MailData) Message` (redacted `MailData`; recipient `To` is always forced to `MailData.To`, and worker panics report `ErrUnavailable`) and `InviteTTL`, `ResetTTL`, `ResetCooldown` on `account.Config`. Keep the internal async worker concrete (durable queues plug in behind `Mailer`). In `accountmail`, replace positional args with `SMTPConfig` (`Addr`, `From`, `Username`, `Password`, `ImplicitTLS`, `Timeout`, `RootCAs`, `Now`) redacted in `String`, `GoString`, `LogValue`, and `MarshalJSON`. | Built-in plain-text templates (`7d` invite, `30m` reset, `5m` cooldown); `accountmail.NewSMTP(SMTPConfig)` with 15s timeout and mandatory TLS |
| **Password hashing & policy** | `account/password.go:13` hardcodes `var params` (Argon2id 64 MiB, t=3, p=2, exact-match verify), `slots` semaphore = 2 (`account/account.go:195`), min length `15` (`account/password.go:16`), direct `argon2id` calls (`account/account.go:216`, `account/password.go:26,62,67`) | `account.PasswordHasher` (2 methods: `Hash(ctx, password) (string, error)`, `Verify(ctx, password, encodedHash) (bool, error)`). Default `account.NewArgon2id(Argon2idConfig)` configures work factors, `MaxMemory`/`MaxIterations`/`MaxParallelism` verification ceilings, and `MaxConcurrent` (enabling rolling upgrades). Keep `Config.RejectPassword` and add `Config.MinPasswordLength` (default `15`, floor `8`, 1024-byte UTF-8 ceiling stays enforced) plus `Service.MinPasswordLength()`. | `account.NewArgon2id(Argon2idConfig{})`: 64 MiB, t=3, p=2, salt 16, key 32, max 2 concurrent |
| **Clock & random sources** | Unexported `s.now` (`account/account.go:194`) and `c.clock` (`login/config.go:253`); direct `time.Now()` in `loginhttp/http.go:28`, `loginhttp/limit.go:48`, `accountmail/smtp.go:81`; `rand.Text()` for user IDs (`account/account.go:277`, `account/admit.go:127`, `account/password.go:167`); `crypto/rand` for secrets (`account/account.go:238`, `login/login.go:88`) | **No `Clock` interface:** add `Now func() time.Time` to `account.Config`, `login.Config`, `accountmail.SMTPConfig`, and `loginhttp.Web.WithClock`. **No pluggable CSPRNG:** keep `crypto/rand` fixed for session tokens, link secrets, state, nonce, and PKCE verifiers to prevent weak-PRNG mistakes. Add optional `NewID func() string` on `account.Config` for custom account ID formats (UUIDv7, ULID, prefixed IDs). | `time.Now`, `crypto/rand.Text` (IDs), `crypto/rand.Reader` (secrets) |
| **Rate-limit backend** | `account/limit.go` hardcodes a per-process 1-minute fixed window (`8192` keys at line 39), `r.RemoteAddr` (IPv6 `/64`), and fixed counts (`20`/`10`/`10`); `loginhttp/limit.go` hardcodes a per-process global token bucket (`WithStartLimit`) | New zero-dependency package `ratelimit` with 1-method interface `Limiter`. Wire into `account.Config.Limits` (`RateLimits{Limiter, ClientKey, Window, FormPerClient, LoginPerUsername, ForgotPerClient}`; empty `ClientKey` falls back to `RemoteAddr`) and `loginhttp.Web.WithRateLimiter`. Username limiter keys are domain-separated SHA-256 digests (`origin + "\x00" + normalized username`), avoiding plaintext usernames in limiter keys (though common usernames remain guessable by an external limiter). | `ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: 8192})` for `account`; keep `loginhttp.Web.WithStartLimit(perSec, burst)` as the 1-call local default |
| **Rendering** | `account/account.go:120` (`Config.Render`) is already pluggable; `builtin` template and CSP are unexported (`account/http.go:284`); `ErrPassword` message hardcodes `15` (`account/http.go:49,265`) | Keep `Config.Render func(http.ResponseWriter, *http.Request, Page)` with no wrapper interface. Export `account.DefaultRender` so custom renderers can handle selected page kinds and delegate the rest. Format password-length text and `minlength` attribute from `MinPasswordLength`. | `account.DefaultRender` (minimal CSP-protected HTML forms + plain-text errors) |
| **HTTP routing** | `account/http.go:99` (`Routes()`) hardcodes the `/auth/` prefix, an internal `http.ServeMux`, and `/auth/login` redirects; `Protect` uses `http.CrossOriginProtection` + exact `Origin`; `loginhttp` is already router-agnostic via `net/http` | **No custom `Router` interface:** standard `http.Handler` already composes with `http.ServeMux` and third-party routers. Add `Config.BasePath string` (default `"/auth"`) so routes, redirects, built-in links, and mail links stay aligned; add `Service.Handler(kind PageKind) http.Handler` for mounting individual routes without `Routes()`'s internal mux. Keep cookie security flags (`HttpOnly`, `Secure`, `Path=/`, `SameSite=Lax`) fixed; optionally expose `AttemptLifetime` and `MaxPending` on `login.Config` (defaults `5m` / `4`). | `Service.Routes()` mounted at `/auth/`; `loginhttp.New(client).Handlers(...)` |

### Per-seam notes

- **DB engine, SQL dialect & migrations.** Engine-specific details stay strictly inside `store/sqlite` and `store/postgres`. Callers still create and configure `*sql.DB` (driver choice, connection pool, busy timeout, TLS) and run migrations explicitly. SQLite step 2's rebuild guards move unchanged into `store/sqlite/migrations/account/0002_oidc_admission.sql`.
- **Storage split.** Separating `Store` and `SessionStore` lets an app keep accounts in PostgreSQL or SQLite while moving ephemeral sessions to Redis (or `memory.NewSessions()` in tests). SQL `SessionStore` implementations still require pairing with their own `Store` because `authkit_sessions` references `authkit_users`. `LinkStore` stays a capability interface on `Store` because invite creation, password updates, disabling, and link redemption must be atomic with account state. When `Config.Sessions` is nil or references the same backend as `Config.Store`, `AtomicSessionStore` keeps single-query reads, single-transaction rotation, and revision-aware cleanup without widening the required interfaces.
- **Mailer & email composition.** Keeping the in-memory worker concrete avoids inventing a queue abstraction inside `account`. Applications needing durable delivery retries implement `account.Mailer` to enqueue the message in their own job system. `MailData` redacts link tokens in `String`, `GoString`, `LogValue`, and `MarshalJSON` just like `Message`. `Service` always overwrites `Message.To` with `MailData.To` after formatting, and recovers panics in `FormatMail` and `Mailer.Send` inside `deliverLink`/`send` so failed deliveries still invalidate the exact link digest before reporting `ErrUnavailable`.
- **Password hashing & policy.** Exposing `MaxMemory`, `MaxIterations`, and `MaxParallelism` separately from creation parameters lets operators increase Argon2id cost on new hashes while continuing to verify existing hashes during a rolling migration. Verification also bounds total encoded hash size before decoding and caps salt and derived key lengths at `max(SaltLength, 64)` and `max(KeyLength, 64)` bytes. During a rolling upgrade, the dummy hash for unknown usernames uses the new parameters while existing accounts still verify with their stored cost, so response timing can temporarily distinguish existing usernames until hashes are upgraded.
- **Clock & randomness.** A `func() time.Time` field replaces a single-method `Clock` interface and stays trivial to inject in tests. Keeping `crypto/rand` non-configurable removes an entire class of misconfiguration bugs. Custom `Config.NewID` generators must return globally unique IDs that are never reused across deletions, database recreations, or restarts; reusing an ID at revision 1 with split `Sessions` can allow an old cookie to authenticate a different account.
- **Rate limiting.** `account` hashes `origin + "\x00" + normalized username` with SHA-256 before constructing limiter keys (so multi-replica limiters agree on keys while avoiding plaintext usernames, though common usernames remain guessable by an external limiter), and `loginhttp` uses a global key for start throttling. Empty `ClientKey` return values fall back to `RemoteAddr`.
- **Rendering & routing.** Exporting `DefaultRender` eliminates copying the built-in CSP and token-fragment script when an app only wants to customize one page (such as login). `BasePath` keeps built-in links, form actions, and generated mail links consistent when mounted outside `/auth`.

## 2. Core interface definitions

### `account` storage

```go
// ErrNotFound reports that no matching account, session, or link exists.
var ErrNotFound = errors.New("account: not found")

// StoredUser holds the persisted state of one account. Never expose password
// hashes outside PasswordHasher or include them in logs, events, or UI views.
type StoredUser struct {
	ID           string
	Username     string
	Email        string // empty for an OIDC account created without one
	Role         string
	Disabled     bool
	Revision     int64
	PasswordHash string // empty for OIDC and pending local accounts
	Issuer       string
	Subject      string
	Groups       []string
}

// OIDCUpdate describes fields to apply to an enabled OIDC account.
// SetEmail replaces the stored email (empty clears it). Role, when non-empty,
// replaces the stored role; an empty Role keeps the current stored role.
// Groups always replaces the stored group snapshot (nil or empty clears it).
type OIDCUpdate struct {
	SetEmail bool
	Email    string
	Role     string
	Groups   []string
}

// Store persists accounts. All methods must be safe for concurrent use.
// Return ErrNotFound for missing rows and ErrConflict for uniqueness clashes.
// Any other error is mapped to ErrUnavailable by Service.
type Store interface {
	Create(ctx context.Context, u StoredUser) error
	GetByID(ctx context.Context, id string) (StoredUser, error)
	GetByUsername(ctx context.Context, username string) (StoredUser, error)
	GetByOIDC(ctx context.Context, issuer, subject string) (StoredUser, error)
	List(ctx context.Context) ([]StoredUser, error)

	// UpdateOIDC applies upd only when the account exists, is an OIDC account,
	// and is enabled, returning the current revision (or ErrNotFound / ErrConflict).
	UpdateOIDC(ctx context.Context, id string, upd OIDCUpdate) (revision int64, err error)

	// SetRole updates the role of an active or disabled claimed account
	// (password or OIDC), returning its username.
	SetRole(ctx context.Context, id, role string) (username string, err error)

	// SetDisabled sets disabled. When disabling, it must atomically bump
	// Revision and clear any pending link associated with the account.
	SetDisabled(ctx context.Context, id string, disabled bool) (username string, err error)

	// BumpRevision increments the account revision, ending all existing sessions.
	BumpRevision(ctx context.Context, id string) (username string, err error)

	// SetPassword replaces the password hash of a local account (issuer == ""),
	// atomically bumps Revision, and clears any pending link.
	SetPassword(ctx context.Context, id, hash string, expectRevision int64) (username, email string, err error)

	// Delete removes the account and returns its username.
	Delete(ctx context.Context, id string) (username string, err error)
}
```

When `expectRevision` is `0`, `SetPassword` applies unconditionally for administrative resets on any local account (including pending invitations). When non-zero, it requires the current revision to match (`ChangePassword`).

```go
// Session represents one browser session keyed by the SHA-256 digest of its cookie value.
type Session struct {
	Digest   string
	UserID   string
	Revision int64
	Expires  time.Time
}

// SessionStore persists browser sessions. Optional on account.Config when
// Config.Store also implements SessionStore. SQL implementations require
// pairing with their own Store because authkit_sessions references authkit_users.
type SessionStore interface {
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, digest string, now time.Time) (Session, error)
	DeleteSession(ctx context.Context, digest string) (userID string, err error)
	DeleteUserSessions(ctx context.Context, userID string) error
	// PurgeSessions removes only expired sessions (expires <= now).
	PurgeSessions(ctx context.Context, now time.Time) error
}
```

To keep single-query `JOIN` reads, single-transaction session rotation, and revision-aware cleanup when `Store` and `Sessions` refer to the same backend, `Service` checks one optional fast-path interface:

```go
// AtomicSessionStore is implemented by stores that back both accounts and
// sessions in one storage engine. Store.Delete must remove both the account
// and its sessions atomically in one transaction or lock.
type AtomicSessionStore interface {
	AuthenticateSession(ctx context.Context, digest string, now time.Time) (StoredUser, error)
	StartSession(ctx context.Context, s Session, replaceDigest string, allowRole func(string) bool) (StoredUser, error)
	PurgeStaleSessions(ctx context.Context, now time.Time) error
}
```

Third-party stores only need to implement `Store` and `SessionStore`; `Service` falls back safely when `AtomicSessionStore` is absent.

```go
// LinkKind identifies a one-time emailed account link.
type LinkKind string

const (
	LinkInvite LinkKind = "invite"
	LinkReset  LinkKind = "reset"
)

// LinkStore persists single-use invitation and password reset links.
// It is an optional capability interface implemented by Config.Store and is
// required only when Config.Mailer is non-nil.
type LinkStore interface {
	// UpsertInvite creates a pending local account or rotates its invite link
	// when username, role, and email match an enabled pending local account.
	UpsertInvite(ctx context.Context, user StoredUser, digest string, expires time.Time) (userID string, err error)

	// IssueReset records a reset link for an eligible local account whose
	// cooldown has elapsed, returning its username (or ErrNotFound).
	IssueReset(ctx context.Context, email, digest string, expires, nextAllowed, now time.Time) (username string, err error)

	// FindLink returns the account ID for a live, unexpired link matching kind.
	FindLink(ctx context.Context, digest string, kind LinkKind, now time.Time) (userID string, err error)

	// RedeemLink atomically verifies digest, kind, expiry, enabled state, and
	// account eligibility (pending for invite, active password for reset),
	// sets passwordHash, bumps Revision, and consumes the link in one write.
	RedeemLink(ctx context.Context, userID, digest string, kind LinkKind, passwordHash string, now time.Time) (username, email string, err error)

	// ClearLink invalidates one exact link digest (used after delivery failure).
	ClearLink(ctx context.Context, digest string) error

	// PurgeLinks clears expired link digests.
	PurgeLinks(ctx context.Context, now time.Time) error
}
```

### `account` password hashing

```go
// PasswordHasher hashes and verifies local account passwords. Implementations
// must bound concurrent work, honor context cancellation, and return
// ErrUnavailable on capacity exhaustion.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, encodedHash string) (bool, error)
}

// Argon2idConfig configures the default Argon2id hasher. Zero fields use
// safe defaults: 64 MiB memory, 3 iterations, parallelism 2, 16-byte salt,
// 32-byte key, MaxMemory = Memory, MaxIterations = max(4*Iterations, 16),
// MaxParallelism = max(4*Parallelism, 16), and MaxConcurrent = 2.
type Argon2idConfig struct {
	Memory         uint32
	Iterations     uint32
	Parallelism    uint8
	SaltLength     uint32
	KeyLength      uint32
	MaxMemory      uint32 // upper bound accepted when verifying existing hashes
	MaxIterations  uint32 // upper bound accepted when verifying existing hashes
	MaxParallelism uint8  // upper bound accepted when verifying existing hashes
	MaxConcurrent  int
}

func NewArgon2id(cfg Argon2idConfig) (*Argon2id, error)
```

### `account` mail & formatting

```go
// Mailer delivers a message to exactly one recipient. Unchanged from v0.3.0.
type Mailer interface {
	Send(context.Context, Message) error
}

// MailKind identifies an account email template.
type MailKind string

const (
	MailInvite          MailKind = "invite"
	MailReset           MailKind = "reset"
	MailPasswordChanged MailKind = "password_changed"
)

// MailData supplies fields for Config.FormatMail. Link is empty for
// MailPasswordChanged and redacted by String, GoString, and MarshalJSON.
type MailData struct {
	Kind     MailKind
	To       string
	Username string
	Origin   string
	Link     string // contains a one-time token in the URL fragment
	TTL      time.Duration
}
```

### `ratelimit`

```go
// Package ratelimit provides a small rate-limiting interface and an in-memory
// default used by account and loginhttp.
package ratelimit

// Limiter decides whether a request identified by key may proceed within limit
// requests per window. On a non-nil error callers must fail closed.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error)
}

type MemoryConfig struct {
	MaxKeys int              // default 8192
	Now     func() time.Time // default time.Now
}

func NewMemory(cfg MemoryConfig) *Memory
```

### `login` attempt store (unchanged) and targeted generics

```go
// AttemptStore is unchanged from v0.3.0.
type AttemptStore interface {
	Put(ctx context.Context, key [32]byte, a Attempt, now time.Time) error
	Take(ctx context.Context, key [32]byte, now time.Time) (Attempt, bool, error)
}

// Claim unmarshals a selected ID token or UserInfo claim into T.
// Missing, null, or malformed values return the zero value and false.
func Claim[T any](id Identity, name string) (T, bool)

// TokenClaim unmarshals a selected signed ID token claim into T.
// UserInfo-sourced claims always return the zero value and false.
func TokenClaim[T any](id Identity, name string) (T, bool)
```

`Claim[T]` and `TokenClaim[T]` avoid repetitive `json.Unmarshal(id.Claims[name], &v)` checks for structured custom claims (nested role objects, numeric tenant IDs, custom structs) while keeping `TokenString`, `TokenStrings`, `ClaimString`, `ClaimStrings`, and `ClaimKeys` intact for their strict validation semantics.

`account.Service` and `login.Client` are intentionally **not** generic: making them type-parameterized would force every caller, handler signature, and CLI wrapper to carry type arguments without preventing any real bug or eliminating meaningful boilerplate.

## 3. Proposed package layout & dependency graph

```text
authkit/
├── login/           # OIDC protocol, Identity, AttemptStore interface, Claim[T]/TokenClaim[T]
├── loginhttp/       # net/http handlers, WithStartLimit, WithRateLimiter, WithClock
├── logintest/       # Loopback TLS fake OIDC issuer for tests
├── ratelimit/       # Limiter interface + Memory default (zero external dependencies)
├── account/         # Service, Store/SessionStore/LinkStore/PasswordHasher/Mailer interfaces,
│                    # NewArgon2id, DefaultRender, BasePath, Handler(kind), FormatMail, NewID, Now
├── accountcli/      # CLI admin commands over *account.Service (unchanged API)
├── accountmail/     # SMTP adapter configured via SMTPConfig
├── store/
│   ├── memory/      # Zero-SQL in-memory Accounts, standalone Sessions & Attempts
│   ├── sqlite/      # SQLite 3.35+ Accounts + Attempts + embedded AccountMigrations/AttemptMigrations
│   ├── postgres/    # PostgreSQL Accounts + Attempts + embedded AccountMigrations/AttemptMigrations
│   └── storetest/   # Exported conformance suites: TestAccounts, TestSessions, TestAttempts
├── internal/
│   └── sqlstore/    # Shared SQL query and attempt logic used by store/sqlite and store/postgres
└── examples/
    ├── web/         # OIDC + SCS example using store/memory
    └── accounts/    # Local + OIDC example using store/sqlite
```

### Dependency rules

```text
store/sqlite   ──┐
store/postgres ──┼──> account ──> login, loginhttp, ratelimit
store/memory   ──┘           └──> argon2id (default hasher only)
store/storetest ─┘
accountmail ────────> account
accountcli  ────────> account, login
loginhttp   ────────> login, ratelimit
logintest   ────────> login
```

- `account` imports zero `database/sql` packages and zero SQL drivers.
- `ratelimit` uses only the Go standard library.
- `store/sqlite` and `store/postgres` accept caller-owned `*sql.DB` handles so applications choose their own driver (`modernc.org/sqlite`, `github.com/mattn/go-sqlite3`, `github.com/jackc/pgx/v5/stdlib`, `github.com/lib/pq`), pool limits, and migration runner.
- `store/memory` allows `account`, `accountcli`, unit tests, and prototypes to run with zero SQL dependencies.
- `store/storetest` lets built-in and third-party backends run identical collision, capacity, expiry, revision invalidation, and concurrent redemption tests.

### Single Go module

Authkit stays a single Go module for `v0.4.0`. Under Go's lazy module loading (`go 1.26.0`), SQL drivers imported only in `_test.go` files and `examples/` do not enter a downstream consumer's build graph, and a single module keeps versioning, tagging, and cross-package refactors atomic. Because `store/sqlite` and `store/postgres` already have clean package boundaries, either can be extracted into a Go sub-module later without changing import paths if a future store adds a heavy runtime dependency.

## 4. Usage examples

### One-call default setup (SQLite)

```go
st, err := sqlite.NewAccounts(db, sqlite.WithReadDB(readDB))
if err != nil {
	return err
}
accounts, err := account.New(account.Config{
	Store:      st, // implements Store, SessionStore, LinkStore, and SQL fast paths
	Origin:     "https://reports.example.org",
	CookieName: "reports",
	Passwords:  true,
	Roles:      map[string][]string{"viewer": {"reports.read"}, "admin": {"reports.read"}},
})
```

### Zero-DB test or prototype setup

```go
accounts, err := account.New(account.Config{
	Store:      memory.NewAccounts(),
	Origin:     "http://127.0.0.1:8080",
	CookieName: "demo",
	Development: true,
	Passwords:  true,
	Roles:      map[string][]string{"member": {"reports.read"}},
})
attempts, err := memory.NewAttempts(128)
```

### Custom composition

```go
pgStore, err := postgres.NewAccounts(pgDB)
if err != nil {
	return err
}
accounts, err := account.New(account.Config{
	Store:             pgStore,
	Sessions:          redisSessions,       // custom account.SessionStore
	Limits: account.RateLimits{
		Limiter:   redisLimiter,        // custom ratelimit.Limiter
		ClientKey: trustedProxyClientIP,
	},
	Hasher:            hasher, // from account.NewArgon2id(account.Argon2idConfig{Memory: 128 * 1024, MaxMemory: 128 * 1024, MaxConcurrent: 4})
	MinPasswordLength: 16,
	BasePath:          "/account",
	NewID:             newPrefixedID,
	FormatMail:        brandMailTemplate,
	Render: func(w http.ResponseWriter, r *http.Request, p account.Page) {
		if p.Kind == account.PageLogin {
			renderAppLogin(w, r, p)
			return
		}
		account.DefaultRender(w, r, p)
	},
	Origin:     "https://reports.example.org",
	CookieName: "reports",
	Passwords:  true,
	Mailer:     mailer,
	Roles:      roles,
})
```

## 5. Security invariants preserved across seams

- **Instant revocation on split stores.** When `Store` and `SessionStore` are separate backends (for example, PostgreSQL accounts and Redis sessions), `Authenticate` reads the session from `SessionStore`, loads the account from `Store`, and rejects the request unless `!u.Disabled && u.Revision == sess.Revision`. After creating a session in `SessionStore`, `Service` re-reads the account revision when `AtomicSessionStore` is unavailable; if the account was disabled or its revision changed during sign-in, it deletes the newly created session, records `ReasonChanged` on `EventLoginFailed`, and returns `ErrDenied` (`*RefusedError` carries `ReasonChanged` on OIDC sign-ins; `SignInPassword` collapses its returned refusal to `ReasonCredentials`). `Purge` uses expiry-only `PurgeSessions` on split stores so live sessions are never dropped when the session backend has no user table.
- **Single-use conditional link redemption.** `LinkStore.RedeemLink` owns the atomic conditional write checking link digest, kind, expiry, disabled flag, and lifecycle state (pending for invite, active password for reset). `Service` runs password hashing before calling `RedeemLink`, never holding a database transaction open across Argon2id.
- **No error leakage.** Stores return factual sentinels (`ErrNotFound`, `ErrConflict`); `Service` maps all unexpected storage errors to `ErrUnavailable` without exposing driver text, SQL statements, or bind values.
- **Timing-safe password verification.** On unknown usernames, `Service` still calls `Hasher.Verify` against a precomputed dummy hash generated at startup through the configured `PasswordHasher`.
- **Fail-closed rate limiting.** If `ratelimit.Limiter.Allow` returns an error, `POST /auth/forgot` intentionally suppresses the reset and returns its generic 202 response while reporting `ErrUnavailable` to `OnError` (avoiding disclosure of limiter state on recovery); other account forms fail closed with `ErrUnavailable` (503), and `loginhttp` returns `login.Unavailable` without creating an attempt. Keys contain hashed usernames or caller-derived client keys, never raw passwords or tokens.

## 6. Breaking API changes (pre-1.0 -> `v0.4.0`)

All database schemas and migration SQL are unchanged. Only Go APIs move.

### 1. Account database handles move behind `Config.Store`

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

### 2. Migrations move to store packages

| Before (`v0.3.0`) | After (`v0.4.0`) |
| --- | --- |
| `account.SQLiteMigrations` | `sqlite.AccountMigrations` |
| `account.PostgresMigrations` | `postgres.AccountMigrations` |
| `attempt.SQLiteSchema` | `sqlite.AttemptMigrations` (single-element `[]string`) |
| `attempt.PostgresSchema` | `postgres.AttemptMigrations` (single-element `[]string`) |

### 3. `attempt` package moves into `store/*`

| Before (`v0.3.0`) | After (`v0.4.0`) |
| --- | --- |
| `attempt.NewMemory(cap)` | `memory.NewAttempts(cap)` |
| `attempt.NewSQLite(db, cap)` | `sqlite.NewAttempts(db, cap)` |
| `attempt.NewPostgres(db, cap)` | `postgres.NewAttempts(db, cap)` |

The `attempt/` package is removed outright in `v0.4.0` with no deprecated aliases.

### 4. `accountmail.NewSMTP` switches to `SMTPConfig`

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

`accountmail.NewSMTP` is replaced outright in `v0.4.0` with no positional constructor kept.

## 7. Implementation plan (after approval)

Work proceeds on a feature branch with test-first commits for each behavioral change:

1. Add `ratelimit` (`Limiter`, `MemoryConfig`, `NewMemory`) with race tests; wire into `loginhttp` (`WithRateLimiter`, `WithClock`) and `account`.
2. Add `login.Config` fields (`Now`, `AttemptLifetime`, `MaxPending`) and generic helpers (`Claim[T]`, `TokenClaim[T]`) with tests.
3. Extract `account` interfaces (`Store`, `SessionStore`, `LinkStore`, `AtomicSessionStore`, `PasswordHasher`, `Argon2idConfig`, `NewArgon2id`, `DefaultRender`, `BasePath`, `Handler`, `FormatMail`, `NewID`, `Now`, `InviteTTL`, `ResetTTL`, `ResetCooldown`, `MinPasswordLength`, `Limits`), plus `store/memory` (including standalone `Sessions`) and `store/storetest`.
4. Add `store/sqlite` and `store/postgres` with exact `v0.3.0` SQL migrations, SQLite step-2 guards, account/session/link stores, fast-path interfaces, and attempt stores; run `store/storetest` conformance on both engines.
5. Update `accountmail` (`SMTPConfig`), `examples/`, and docs; remove `attempt/`.
6. Run `gofmt`, `go vet ./...`, `go mod tidy -diff`, and `go test -race -count=1 ./...` on Go 1.26 and Go 1.27 (including PostgreSQL), then complete two automated review rounds and report any open findings before tagging or releasing.
