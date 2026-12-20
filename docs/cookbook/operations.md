# Deployment and verification

[Cookbook](README.md) · [Testing OIDC](../testing.md) · [Contributing](../../CONTRIBUTING.md)

## Before enabling login

- **Choose the right schema.** The [SQLite](../../store/sqlite/migrations/account) and [PostgreSQL](../../store/postgres/migrations/account) account schemas assume one app, unique usernames, unique email addresses where present, one global role and one login method per account. If those assumptions do not fit, implement `account.Store` or keep your account store and use [the protocol packages](../integration.md). Authkit does not import existing users, password hashes or active sessions.
- **Apply migrations in order.** See [apply migrations](#apply-migrations).
- **Register the browser origin.** Use the canonical lower-case HTTPS origin without a default port, path or trailing slash. Serve built-in forms under `/auth/` on that host. Enforce the public host at your proxy. Give every app its own cookie name. Local development permits HTTP on 127.0.0.1, localhost or [::1] with `Development: true`, the same hosts as the OIDC loopback option.
- **Preserve browser headers.** The account handlers use Go's cross-origin protection and require one exact `Origin` on unsafe methods. Missing, null and foreign origins are denied. Keep GET, HEAD and OPTIONS free of application mutations. Keep the forms' `same-origin` referrer policy. The [Fetch standard](https://fetch.spec.whatwg.org/#append-a-request-origin-header) describes how a stricter no-referrer policy can suppress the origin on a form POST.
- **Protect secrets.** Disable request-body, cookie, SQL parameter, reset URL and mail-body logging in proxies, tracing and error reports. Keep SMTP credentials in your secret store. Use trusted configuration for issuer, callback, public origin and SMTP destination.
- **Plan capacity.** Use the primary database, synchronized clocks and one role configuration across replicas. Include a bounded busy timeout on SQLite connections. For OIDC, install the separate [attempt schema](../storage.md) when using an SQL attempt store. Keep sign-in endpoints rate-limited. Pass `sqlite.WithReadDB` when a single-writer pool would delay session checks.

## Apply migrations

`sqlite.AccountMigrations` and `postgres.AccountMigrations` list the schema steps for each engine. Apply each step once, in order, inside one transaction that also records the count. An upgrade applies the steps past that count. Released steps never change. Each file in [store/sqlite/migrations/account](../../store/sqlite/migrations/account) and [store/postgres/migrations/account](../../store/postgres/migrations/account) explains its step in its header.

Step 2 makes email optional for OIDC accounts and adds the groups snapshot. It keeps accounts, passwords, links, sessions and application rows that reference `authkit_users(id)`.

- **PostgreSQL** alters the table in place. Application foreign keys, views and constraint names stay as they are. Apply it like any other step.
- **SQLite** cannot drop `NOT NULL` in place, so the step rebuilds `authkit_users` with [SQLite's procedure for other table changes](https://www.sqlite.org/lang_altertable.html#otheralter). On a fresh install `authkit_users` is empty, so the rebuild cannot reach your rows, and the step applies like any other, even with foreign keys on. When `authkit_users` already has rows and foreign keys are on, dropping the old table would cascade into your tables or null their references, so the step refuses to run and fails with `turn PRAGMA foreign_keys off before this step`. In that case, apply it on one dedicated connection:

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
if err := run(dropObjects, sqlite.AccountMigrations[1]); err != nil {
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

Everything between `BEGIN` and `COMMIT` is one transaction, so a failure anywhere leaves the database as it was. Never run step 2 outside a transaction: SQLite would commit each statement on its own, and a failure part way would leave a half-built table.

Views, and triggers on other tables, that name `authkit_users` make the step fail, because SQLite refuses to rename a table under them. Triggers and indexes on `authkit_users` itself would go with the old table, so the step refuses them with `drop triggers and indexes on authkit_users before this step`. Either way, the step changes nothing. Drop those objects before the step and recreate them after it, in the same transaction, on a fresh install too. Your foreign keys need no change: they name `authkit_users` and point at the rebuilt table.

The SQLite rebuild keeps only the columns authkit defines. Before it changes anything, the step also refuses a second run (`step 2 already applied`) and a table to which your app added columns (`authkit_users has columns this step would drop`). Keep application data in your own tables, keyed by `authkit_users(id)`.

## Operating limits

| Control | Built-in behavior |
| --- | --- |
| Password forms | Fixed one-minute windows per process. 20 submissions per action per source, plus 10 login submissions per normalized username. Successful submissions count. |
| Forgot password | 10 requests per source per minute. The same public 202 is returned when throttled. The database enforces a five-minute per-account cooldown across replicas. |
| Source address | `RemoteAddr`, grouping IPv6 by /64. The service ignores forwarding headers. Configure a trusted proxy adapter before authkit if the Go server sees only the proxy IP. |
| Limiter capacity | 8,192 keys per process per window. New keys are denied at capacity. Use an edge limiter for distributed deployments. |
| OIDC starts | None by default. `loginhttp.New(client).WithStartLimit(perSecond, burst)` adds one token bucket per process, shared by every client. It caps load, not abuse: one client can use it up. Pair it with a per-IP limit at the edge. Over the limit, starts fail with `login.Limited` and `Retry-After`. |
| Password hashing | Two concurrent jobs per service. Excess work returns 503. Benchmark on your hardware. |
| Recovery and change mail | One worker, 64 waiting jobs, 20-second context per job. Overflow reports `ErrUnavailable` through `OnError` when configured. |
| Session cleanup | Schedule `accounts.Purge(ctx)` periodically, for example every 15 minutes. On combined stores (`AtomicSessionStore`) this removes expired and stale-revision sessions; on split stores it removes expired sessions only. It also clears expired link digests. Expiry does not depend on cleanup. |

Monitor 401, 403, 429 and 503 rates separately. Count `OnError` events without user or message data. Use `OnEvent` for an audit log and for sign-in metrics by `Kind`, `Method` and `Reason`. The handler must return promptly and be safe to call concurrently. Close the service after HTTP shutdown. Queued work is best effort. An unavailable mail worker must never cause a password reset to bypass proof of mailbox access.

## Roll out in a new app

1. Review and apply the SQL through your normal migration mechanism. Check provider configuration, relay TLS, sender authorization and local password blocklist.
2. Bootstrap one trusted admin out of band with [accountcli](../../accountcli) or an invitation. Test sign-in end to end. Verify the administrator can recover access and a viewer cannot grant privileges.
3. Test the actual browser, proxy, password manager and email client. Confirm that the link fragment survives mail delivery and is removed from the address bar. Check the provider callback with a real staging registration.
4. Verify 401 after reset, 403 after a demotion, and a new invitation after expiry. Test multiple replicas against the same database.
5. For rollback, stop routing to the new handlers and preserve the tables. A previous service may have independent sessions or password state. Reconcile those explicitly before switching back. Never re-enable a revoked credential as a side effect of rollback.

## Run the reference tests

```sh
go test -race -count=1 -v ./account ./accountmail
go test -race -count=1 ./...
```

[Account tests](../../account), [store conformance tests](../../store/storetest), and [SQL store tests](../../store/sqlite) exercise migrations, invitations, recovery, simultaneous redemption, administrator-set passwords, logout, session revocation, OIDC admission and subject binding, split stores, custom hashers/limiters/pages, return paths, origin checks, audit events, authorization and failure handling. [Mail tests](../../accountmail/smtp_test.go) use a local TLS listener. The PostgreSQL suites under [store/postgres](../../store/postgres) run when `AUTHKIT_TEST_POSTGRES` points at a disposable database. [CI](../../.github/workflows/test.yml) runs both SQL engines. No real email account or provider credentials are required.

## Limits of the built-in service

The `account` service models one global role per account. Per-team, per-tenant and multi-role permission models are permanently out of scope for `account`, as are public self-registration, MFA, passkeys, refresh tokens, bearer token issuance and persistent mail retries. Applications that need per-team roles or their own database schema should compose `login`, `loginhttp` and a `store/*` attempt backend directly — that is the intended composition. For stronger authentication requirements, use an appropriate upstream provider and configure its assurance policy.
