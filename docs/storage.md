# Storing accounts and pending logins

All storage implementations live under `store/`:

| Package | Backends | Migrations |
| --- | --- | --- |
| [`store/memory`](../store/memory) | In-memory accounts, standalone sessions (`memory.NewSessions()`), links and OIDC attempts | None |
| [`store/sqlite`](../store/sqlite) | SQLite 3.35+ accounts, sessions, links and OIDC attempts | `sqlite.AccountMigrations`, `sqlite.AttemptMigrations` |
| [`store/postgres`](../store/postgres) | PostgreSQL accounts, sessions, links and OIDC attempts | `postgres.AccountMigrations`, `postgres.AttemptMigrations` |
| [`store/storetest`](../store/storetest) | Conformance suites (`TestAccounts`, `TestSessions`, `TestAttempts`) | — |

## Pending OIDC logins

Each start saves a **five-minute attempt** (configurable via `login.Config.AttemptLifetime`). The browser receives a random binding cookie. The store holds the PKCE verifier, nonce, return path, callback URL, configuration fingerprint and expiry. Its key is a digest bound to the app, provider, state and browser. A matching callback consumes the record **before** talking to the token endpoint.

This store has no user accounts or authenticated sessions. Treat its data as sensitive. Restrict database access, keep SQL bind values out of logs and avoid sensitive data in return paths.

### Choose an attempt store

| Deployment | Constructor | Lifetime |
| --- | --- | --- |
| One process, ephemeral | `memory.NewAttempts(1000)` | Pending logins disappear on restart |
| One host, durable | `sqlite.NewAttempts(db, 1000)` | Persists in a local SQLite file |
| Multiple replicas | `postgres.NewAttempts(db, 1000)` | Any replica can finish a login |

All constructors return a store and an error. Pass the result to `login.New(ctx, cfg, store)`. The capacity must be positive. Size it for the maximum number of unfinished sign-ins, including abandoned ones. At capacity a start fails with `store_full`. Existing logins can still finish.

The memory store removes expired entries during writes and has no goroutine to stop. For SQL, the app owns the `*sql.DB`, driver, schema and cleanup schedule.

### Install the SQL attempt schema

Copy the matching SQL into a reviewed application migration and apply it once before enabling login. The same SQL is embedded as `sqlite.AttemptMigrations` or `postgres.AttemptMigrations`. Constructors neither run nor validate migrations.

- **[SQLite](../store/sqlite/migrations/attempt/0001_initial.sql)** requires SQLite 3.35+ for `DELETE … RETURNING`. Use a file-backed database. Set a bounded busy timeout on every connection. The tests use `modernc.org/sqlite` with `file:auth.db?_pragma=busy_timeout(5000)`. Writes acquire the lock with `BEGIN IMMEDIATE`.
- **[PostgreSQL](../store/postgres/migrations/attempt/0001_initial.sql)** works with `database/sql`, including `github.com/jackc/pgx/v5/stdlib`. Make the tables visible on every pooled connection. Keep the single `oidc_attempt_guard` row. Starts lock it to serialize cleanup, capacity checks and insertion. Callbacks consume attempts with one conditional delete on the primary.

```go
store, err := postgres.NewAttempts(db, 1000)
if err != nil {
    return nil, err
}
return login.New(ctx, cfg, store)
```

### Operations

- Use one capacity and consistent provider configuration across replicas. Keep clocks synchronized. A configuration change can invalidate in-flight attempts. Offer a fresh sign-in on `config_changed`.
- All stores reject expired attempts even if cleanup has not run. Starts reclaim expired space. To remove old SQL records during quiet periods, call `removed, err := store.Purge(ctx, time.Now())` from an existing scheduled job, for example every five minutes. Monitor errors and counts without recording row values.
- Rate-limit starts at the application or trusted edge. Four pending cookies per browser (configurable via `login.Config.MaxPending`) provide a usability limit. The hard store cap protects against clients that omit cookies.
- During a rollout or rollback, keep the old callback and store available for outstanding attempts or have users restart sign-in. Retire unused tables through your own migration process.

## Writing another store

- For pending logins, implement [`login.AttemptStore`](../login/login.go). Reject duplicate live keys, return `login.ErrFull` on capacity exhaustion, and distinguish a missing attempt from a storage error. A successful `Take` must atomically remove and return the matching live record. Exactly one caller may win across processes. Expiry equal to `now` counts as expired.
- For accounts, implement [`account.Store`](../account/store.go) and optionally [`account.SessionStore`](../account/store.go) (with expiry-only `PurgeSessions`) and [`account.LinkStore`](../account/store.go) (on `Store` itself, required when `Mailer` is set). Stores backing both accounts and sessions may also implement `AtomicSessionStore` for single-query reads, atomic session rotation, and revision-aware `PurgeStaleSessions`. SQL `SessionStore` implementations require pairing with their own `Store` because `authkit_sessions` references `authkit_users`. Use `sqlite.AccountsReady(ctx, db)` or `postgres.AccountsReady(ctx, db)` to check whether `AccountMigrations` have been applied.

Run [`storetest.TestAccounts`](../store/storetest/accounts.go), [`storetest.TestSessions`](../store/storetest/accounts.go) (for standalone session stores) and [`storetest.TestAttempts`](../store/storetest/attempts.go) against separate connections so a process-local mutex cannot mask races.
