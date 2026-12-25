# Deployment and verification

[Cookbook](README.md) · [Testing OIDC](../testing.md) · [Contributing](../../CONTRIBUTING.md)

## Before enabling login

- **Choose the right schema.** The [SQLite](../../store/sqlite/migrations/account) and [PostgreSQL](../../store/postgres/migrations/account) account schemas assume one app, unique usernames, unique email addresses where present, one global role, and one local or OIDC identity per account with optional passkeys. If those rules do not fit, implement `account.Store` or keep your own account store and use [the protocol packages](../integration.md). Authkit does not import existing users, password hashes, or active sessions.
- **Apply migrations in order.** See [apply migrations](#apply-migrations). Call `sqlite.AccountsReady(ctx, db)` or `postgres.AccountsReady(ctx, db)` at startup to refuse to serve with an old schema.
- **Register the browser origin.** Use the canonical lowercase HTTPS origin without a default port, path, or trailing slash. An explicit port must be a decimal from 1 to 65535 with no leading zero. Serve built-in forms under `/auth/` on that host. Enforce the public host at your proxy. Give every app its own cookie name. With `Development: true`, local development permits HTTP on 127.0.0.1, localhost, or [::1], the same hosts as the OIDC loopback option.
- **Keep browser headers.** The account handlers use Go's cross-origin protection and require one exact `Origin` on unsafe methods. A missing, null, or foreign origin is refused. Keep GET, HEAD, and OPTIONS free of application mutations. Keep the forms' `same-origin` referrer policy. The [Fetch standard](https://fetch.spec.whatwg.org/#append-a-request-origin-header) describes how a stricter no-referrer policy can drop the origin from a form POST.
- **Protect secrets.** Turn off logging of request bodies, cookies, SQL parameters, reset URLs, and mail bodies in proxies, tracing, and error reports. Keep SMTP credentials in your secret store. Take the issuer, callback, public origin, and SMTP destination from trusted configuration.
- **Plan capacity.** Use the primary database, synchronized clocks, and one role configuration across replicas. Set a bounded busy timeout on SQLite connections. For OIDC with an SQL attempt store, install the separate [attempt schema](../storage.md). Keep sign-in endpoints rate-limited. Set `ReadDB` in `sqlite.AccountsConfig` when a single-writer pool would delay session checks.

## Apply migrations

`sqlite.AccountMigrations()` and `postgres.AccountMigrations()` return a copy of the schema steps for each engine. Apply each step once, in order, inside one transaction that also records the count. An upgrade applies the steps past that count. Released steps never change. Each file in [store/sqlite/migrations/account](../../store/sqlite/migrations/account) and [store/postgres/migrations/account](../../store/postgres/migrations/account) explains its step in its header.

Step 2 makes email optional for OIDC accounts and adds the groups snapshot. It keeps accounts, passwords, links, sessions, and application rows that reference `authkit_users(id)`.

- **PostgreSQL** alters the table in place. Application foreign keys, views, and constraint names stay as they are. Apply it like any other step.
- **SQLite** cannot drop `NOT NULL` in place, so the step rebuilds `authkit_users` with [SQLite's procedure for other table changes](https://www.sqlite.org/lang_altertable.html#otheralter). On a fresh install `authkit_users` is empty, so the rebuild cannot reach your rows, and the step applies like any other, even with foreign keys on. When `authkit_users` already has rows and foreign keys are on, dropping the old table would cascade into your tables or null their references. The step then refuses to run and fails with `turn PRAGMA foreign_keys off before this step`. In that case, apply it on one dedicated connection.

```go
// dropObjects, createObjects and recordStep are your own SQL. The first two
// drop and recreate your views, triggers and indexes that name authkit_users.
conn, err := db.Conn(ctx)
if err != nil {
	return err
}
defer conn.Close()
// The pragma has no effect inside a transaction.
if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
	return err
}
defer conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA foreign_keys=ON")
tx, err := conn.BeginTx(ctx, nil)
if err != nil {
	return err
}
defer tx.Rollback()
run := func(queries ...string) error {
	for _, q := range queries {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}
if err := run(dropObjects, sqlite.AccountMigrations()[1]); err != nil {
	return err
}
var broken int
err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&broken)
if err != nil || broken != 0 {
	return fmt.Errorf("foreign key check: %d rows, %v", broken, err)
}
if err := run(createObjects, recordStep); err != nil {
	return err
}
return tx.Commit()
```

Everything between `BEGIN` and `COMMIT` is one transaction, so a failure anywhere leaves the database as it was. Never run step 2 outside a transaction. SQLite would commit each statement on its own, and a failure partway through would leave a half-built table.

Views, and triggers on other tables, that name `authkit_users` make the step fail, because SQLite refuses to rename a table under them. Triggers and indexes on `authkit_users` itself would go with the old table, so the step refuses them with `drop triggers and indexes on authkit_users before this step`. Either way, the step changes nothing. Drop those objects before the step and recreate them after it, in the same transaction, on a fresh install too. Your foreign keys need no change. They name `authkit_users` and point at the rebuilt table.

The SQLite rebuild keeps only the columns authkit defines. Before it changes anything, the step also refuses a second run with `step 2 already applied`. It refuses a table to which your app added columns with `authkit_users has columns this step would drop`. Keep application data in your own tables, keyed by `authkit_users(id)`.

Step 3 adds [passkeys](passkeys.md) and short-lived ceremonies. Apply [SQLite step 3](../../store/sqlite/migrations/account/0003_passkeys.sql) or [PostgreSQL step 3](../../store/postgres/migrations/account/0003_passkeys.sql) after step 2, even if passkeys will be disabled. Both create empty tables and indexes. SQLite adds a cleanup trigger for connections without foreign key enforcement. Existing accounts, sessions, links and OIDC attempts stay intact. Both readiness checks require the new tables.

Deploy the schema before the code. Enable the feature only once all replicas agree on the origin, cookie name and policies. With passkeys enabled, new session cookies include the sign-in time covered by the stored digest. Previous cookies still authenticate but require a new sign-in to register a passkey. Earlier versions cannot read the timestamped cookies, so expect affected users to sign in again on rollback.

During rollback, restore an alternate login method first, disable the passkey UI and keep the tables. Unfinished ceremonies can expire. Earlier servers cannot accept passkeys, and dropping the tables would require everyone to enroll again. Revoke sessions explicitly if you want to end existing access.

## Operating limits

| Control | Built-in behavior |
| --- | --- |
| Passkeys | Each route uses its own client bucket with the form limits, by default 20 requests per minute. Each account can hold 20 keys per relying party. Enrollment requires a sign-in within ten minutes by default. Each store accepts up to 4,096 pending ceremonies across all clients. Limit starts at the edge to avoid exhausting that capacity. |
| Password forms | Fixed one-minute windows. 20 submissions per form per client, and 10 login submissions per normalized username. Successful submissions count. Set `accounthttp.Config.Limits` to change them. |
| Forgot password | 10 requests per client per minute. A throttled request gets the same public 202. The database enforces a five-minute cooldown per account across replicas. |
| Client key | `RemoteAddr`, with IPv6 grouped by /64. The service ignores forwarding headers. Set `RateLimits.ClientKey` to a trusted proxy adapter if the Go server sees only the proxy address. |
| Limiter backends | `RateLimits.Limiter` counts submissions per client. `RateLimits.UsernameLimiter` counts login attempts per username. Each nil limiter gets its own `ratelimit.NewMemory`. A set `Limiter` with a nil `UsernameLimiter` serves both. Username keys are SHA-256 digests of the origin and the normalized username, never the plain username. A limiter error refuses the form with 503, except on the forgot form, which still returns 202 and reports `account.ErrUnavailable` to `OnError`. |
| In-memory limiter | `ratelimit.NewMemory` tracks 8,192 keys by default, spread over 64 shards with a `hash/maphash` seed chosen per limiter. A client cannot aim its keys at one shard. A full shard replaces its oldest key that has not reached its limit. A shard that holds only limited keys refuses new keys until one window ends. `NewMemory` returns an error for a negative `MaxKeys`. For several replicas, use a shared `ratelimit.Limiter` or an edge limiter. |
| OIDC starts | None by default. Set `Limiter`, `Limit`, and `Window` in `loginhttp.Config`. Without `ClientKey`, one window per limiter is shared by every client. It caps load and does not stop abuse, because one client can use it up. Pair it with a per-IP limit at the edge. Over the limit, starts fail with `login.Limited` and `Retry-After`. |
| Password hashing | `MaxConcurrent` jobs per service, `GOMAXPROCS` clamped to 2 through 4 by default, and `MaxQueue` waiting callers, four times that by default. Work beyond the queue returns 503. Benchmark on your hardware. |
| Reset requests | One `accounthttp` worker, 64 queued requests, and 20 seconds per request. Overflow reports `account.ErrUnavailable` to `accounthttp.Config.OnError`. |
| Password change notices | Sent on the request goroutine after the change commits. A failure goes to `account.Config.OnError` and does not undo the change. |
| Session cleanup | Call `accounts.Purge(ctx)` on a schedule, for example every 15 minutes. It clears expired link digests and sessions. It clears expired ceremonies only when passkeys are enabled. With a combined store that implements `account.SessionTx`, it also removes sessions of deleted accounts and sessions with a stale revision. Expiry does not depend on cleanup. |

Monitor 401, 403, 429, and 503 rates separately. Count `OnError` events without user or message data. Use `OnEvent` for an audit log and for sign-in metrics by `Kind`, `Method`, and `Reason`. The handler must return promptly and be safe to call concurrently. After HTTP shutdown, call `web.Shutdown(ctx)` to finish queued reset requests, or `web.Close()` to drop them, before you close the database. `account.Service` starts no goroutines and needs no shutdown. An unavailable mail relay must never let a password reset skip proof of mailbox access.

## Roll out in a new app

1. Review and apply the SQL through your normal migration mechanism. Check the provider configuration, relay TLS, sender authorization, and local password blocklist.
2. Bootstrap one trusted admin out of band with [accountcli](../../accountcli) or an invitation. Test sign-in end to end. Verify that the administrator can recover access and that a viewer cannot grant privileges.
3. Test the actual browser, proxy, password manager, and email client. Confirm that the link fragment survives mail delivery and disappears from the address bar. Check the provider callback with a real staging registration.
4. Verify a 401 after a reset, a 403 after a demotion, and a new invitation after expiry. Test several replicas against the same database.
5. For rollback, stop routing to the new handlers and keep the tables. An earlier service may hold its own sessions or password state. Reconcile them explicitly before you switch back. Never re-enable a revoked credential as a side effect of rollback.

## Run the reference tests

Run the library tests from the module root and the example tests from the `examples` module.

```sh
go test -race -count=1 -v ./account ./accounthttp ./accountmail
go test -race -count=1 ./...
cd examples && go test -race ./...
```

[Account tests](../../account), [HTTP tests](../../accounthttp), [store conformance tests](../../store/storetest), and [SQL store tests](../../store/sqlite) cover migrations, invitations, recovery, simultaneous redemption, administrator-set passwords, logout, session revocation, OIDC admission and subject binding, split stores, transaction rollback, custom hashers, limiters and pages, return paths, origin checks, audit events, authorization, and failure handling. [Mail tests](../../accountmail/smtp_test.go) use a local TLS listener. The PostgreSQL suites under [store/postgres](../../store/postgres) run when `AUTHKIT_TEST_POSTGRES` points at a disposable database. [CI](../../.github/workflows/test.yml) runs both SQL engines. No real email account or provider credentials are needed.

## Limits of the built-in service

The `account` service models one global role per account. Per-team, per-tenant, and multi-role permission models stay out of scope for `account`. So do public self-registration, MFA, refresh tokens, bearer token issuance, and persistent mail retries. An application that needs per-team roles or its own database schema composes `login`, `loginhttp`, and a `store/*` attempt store directly. For stronger authentication, use a suitable upstream provider and configure its assurance policy.
