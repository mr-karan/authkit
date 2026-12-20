# Storing pending logins

Each start saves a **five-minute attempt**. The browser receives a random binding cookie. The store holds the PKCE verifier, nonce, return path, callback URL, configuration fingerprint and expiry. Its key is a digest bound to the app, provider, state and browser. A matching callback consumes the record **before** talking to the token endpoint.

This store has no user accounts or authenticated sessions. Treat its data as sensitive. Restrict database access, keep SQL bind values out of logs and avoid sensitive data in return paths.

## Choose a store

| Deployment | Constructor | Lifetime |
| --- | --- | --- |
| One process, ephemeral | `attempt.NewMemory(1000)` | Pending logins disappear on restart |
| One host, durable | `attempt.NewSQLite(db, 1000)` | Persists in a local SQLite file |
| Multiple replicas | `attempt.NewPostgres(db, 1000)` | Any replica can finish a login |

All constructors return a store and an error. Pass the result to `login.New(ctx, cfg, store)`. The capacity must be positive. Size it for the maximum number of unfinished sign-ins, including abandoned ones. At capacity a start fails with `store_full`. Existing logins can still finish.

The memory store removes expired entries during writes and has no goroutine to stop. For SQL, the app owns the `*sql.DB`, driver, schema and cleanup schedule.

## Install the SQL schema

Copy the matching SQL into a reviewed application migration and apply it once before enabling login. The same SQL is embedded as `attempt.SQLiteSchema` or `attempt.PostgresSchema`. Constructors neither run nor validate migrations.

- **[SQLite](../attempt/sqlite.sql)** requires SQLite 3.35+ for `DELETE … RETURNING`. Use a file-backed database. Set a bounded busy timeout on every connection. The tests use `modernc.org/sqlite` with `file:auth.db?_pragma=busy_timeout(5000)`. Writes acquire the lock with `BEGIN IMMEDIATE`.
- **[PostgreSQL](../attempt/postgres.sql)** works with `database/sql`, including `github.com/jackc/pgx/v5/stdlib`. Make the tables visible on every pooled connection. Keep the single `oidc_attempt_guard` row. Starts lock it to serialize cleanup, capacity checks and insertion. Callbacks consume attempts with one conditional delete on the primary.

For example, given a migrated PostgreSQL database, the startup code can be as small as

```go
store, err := attempt.NewPostgres(db, 1000)
if err != nil {
    return nil, err
}
return login.New(ctx, cfg, store)
```

## Operations

- Use one capacity and consistent provider configuration across replicas. Keep clocks synchronized. A configuration change can invalidate in-flight attempts. Offer a fresh sign-in on `config_changed`.
- All stores reject expired attempts even if cleanup has not run. Starts reclaim expired space. To remove old SQL records during quiet periods, call `removed, err := store.Purge(ctx, time.Now())` from an existing scheduled job, for example every five minutes. Monitor errors and counts without recording row values.
- Rate-limit starts with `WithStartLimit` or at a trusted edge. Four pending cookies per browser provide a usability limit. The hard store cap protects against clients that omit cookies.
- During a rollout or rollback, keep the old callback and store available for outstanding attempts or have users restart sign-in. Retire unused tables through your own migration process.

## Writing another store

Implement [`login.AttemptStore`](../login/login.go). Reject duplicate live keys, return `login.ErrFull` on capacity exhaustion, and distinguish a missing attempt from a storage error. A successful `Take` must atomically remove and return the matching live record. Exactly one caller may win across processes. Expiry equal to `now` counts as expired.

Use the [store tests](../attempt/store_test.go) as a checklist. Run against separate connections so a process-local mutex cannot mask races.
