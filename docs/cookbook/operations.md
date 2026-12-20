# Deployment and verification

[Cookbook](README.md) · [Testing OIDC](../testing.md) · [Contributing](../../CONTRIBUTING.md)

## Before enabling login

- **Choose the right schema.** The [account schema](../../account/migrations) assumes one app, unique usernames, unique email addresses where present, one global role and one login method per account. If those assumptions do not fit, keep your account store and use [the protocol packages](../integration.md). Authkit does not import existing users, password hashes or active sessions.
- **Apply migrations in order.** `account.Migrations` lists the schema steps. Apply each once, in order, through your runner, and record the count. An upgrade applies the steps past that count. Step 2 rebuilds `authkit_users` to make email optional for OIDC accounts and add the groups snapshot. It keeps accounts, passwords and links, and ends every session.
- **Register the browser origin.** Use the canonical lower-case HTTPS origin without a default port, path or trailing slash. Serve built-in forms under `/auth/` on that host. Enforce the public host at your proxy. Give every app its own cookie name. Local development permits HTTP on 127.0.0.1, localhost or [::1] with `Development: true`, the same hosts as the OIDC loopback option.
- **Preserve browser headers.** The account handlers use Go's cross-origin protection and require one exact `Origin` on unsafe methods. Missing, null and foreign origins are denied. Keep GET, HEAD and OPTIONS free of application mutations. Keep the forms' `same-origin` referrer policy. The [Fetch standard](https://fetch.spec.whatwg.org/#append-a-request-origin-header) describes how a stricter no-referrer policy can suppress the origin on a form POST.
- **Protect secrets.** Disable request-body, cookie, SQL parameter, reset URL and mail-body logging in proxies, tracing and error reports. Keep SMTP credentials in your secret store. Use trusted configuration for issuer, callback, public origin and SMTP destination.
- **Plan capacity.** Use the primary database, synchronized clocks and one role configuration across replicas. Include a bounded busy timeout on SQLite connections. For OIDC, install the separate [attempt schema](../storage.md) when using an SQL attempt store. Keep sign-in endpoints rate-limited. Use `ReadDB` when a single-writer pool would delay session checks.

## Operating limits

| Control | Built-in behavior |
| --- | --- |
| Password forms | Fixed one-minute windows per process. 20 submissions per action per source, plus 10 login submissions per normalized username. Successful submissions count. |
| Forgot password | 10 requests per source per minute. The same public 202 is returned when throttled. The database enforces a five-minute per-account cooldown across replicas. |
| Source address | `RemoteAddr`, grouping IPv6 by /64. The service ignores forwarding headers. Configure a trusted proxy adapter before authkit if the Go server sees only the proxy IP. |
| Limiter capacity | 8,192 keys per process per window. New keys are denied at capacity. Use an edge limiter for distributed deployments. |
| OIDC starts | None by default. `loginhttp.New(client).WithStartLimit(perSecond, burst)` adds one token bucket per process. Over the limit, starts fail with `login.Limited` and `Retry-After`. |
| Password hashing | Two concurrent jobs per service. Excess work returns 503. Benchmark on your hardware. |
| Recovery and change mail | One worker, 64 waiting jobs, 20-second context per job. Overflow reports `ErrUnavailable` through `OnError` when configured. |
| Session cleanup | Schedule `accounts.Purge(ctx)` periodically, for example every 15 minutes. This removes expired and stale sessions and clears expired link digests. Expiry does not depend on cleanup. |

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

[Account tests](../../account) exercise migrations, invitations, recovery, simultaneous redemption, administrator-set passwords, logout, session revocation, OIDC admission and subject binding, custom pages, return paths, origin checks, audit events, authorization and failure handling. [Mail tests](../../accountmail/smtp_test.go) use a local TLS listener. The PostgreSQL lifecycle subtest runs when `AUTHKIT_TEST_POSTGRES` points at a disposable database. [CI](../../.github/workflows/test.yml) runs both SQL engines. No real email account or provider credentials are required.

## Limits of the built-in service

The `account` service models one global role per account in its own schema. Per-team, per-tenant and multi-role permission models are permanently out of scope for `account`, as are public self-registration, MFA, passkeys, refresh tokens, bearer token issuance and persistent mail retries. Applications that need per-team roles, custom session stores or their own SQLite/PostgreSQL schema should compose `login`, `loginhttp` and `attempt` directly — that is the intended composition. For stronger authentication requirements, use an appropriate upstream provider and configure its assurance policy.
