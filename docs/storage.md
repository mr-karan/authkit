# Storing accounts and pending logins

All storage implementations live under `store/`.

| Package | Backends | Migrations |
| --- | --- | --- |
| [`store/memory`](../store/memory) | In-memory accounts with sessions, standalone sessions, and OIDC attempts | None |
| [`store/sqlite`](../store/sqlite) | SQLite 3.35+ accounts with sessions, and OIDC attempts | `sqlite.AccountMigrations()`, `sqlite.AttemptMigrations()` |
| [`store/postgres`](../store/postgres) | PostgreSQL accounts with sessions, and OIDC attempts | `postgres.AccountMigrations()`, `postgres.AttemptMigrations()` |
| [`store/storetest`](../store/storetest) | Conformance suites `TestAccounts`, `TestSessions`, `TestPasskeys`, and `TestAttempts` | None |

Released steps are unchanged. Apply [account step 3](cookbook/operations.md#apply-migrations) after the two original steps. The OIDC attempt schema is unchanged.

## Pending OIDC logins

Each start saves an attempt that lives for five minutes. Change the lifetime with `login.Config.AttemptLifetime`. The browser receives a random binding cookie. The store holds the PKCE verifier, nonce, return path, callback URL, configuration fingerprint, and expiry. The record key is a digest bound to the app, provider, state, and browser. A matching callback consumes the record before the client calls the token endpoint.

This store has no user accounts or authenticated sessions. Treat its data as sensitive. Restrict database access, keep SQL bind values out of logs, and keep sensitive data out of return paths.

### Choose an attempt store

| Deployment | Constructor | Lifetime |
| --- | --- | --- |
| One process, ephemeral | `memory.NewAttempts(1000)` | Pending logins disappear on restart. |
| One host, durable | `sqlite.NewAttempts(sqlite.AttemptsConfig{DB: db, Capacity: 1000})` | Pending logins persist in a local SQLite file. |
| Several replicas | `postgres.NewAttempts(postgres.AttemptsConfig{DB: db, Capacity: 1000})` | Any replica can finish a login. |

Every constructor returns a store and an error. Put the store in `login.Config.Store` and call `login.New(ctx, cfg)`. The capacity must be positive. Size it for the largest number of unfinished sign-ins, including abandoned ones. At capacity, a start fails with `login.ReasonStoreFull`. Existing logins can still finish.

The memory store removes expired entries during writes and starts no goroutines. For SQL, the app owns the `*sql.DB`, the driver, the schema, and the cleanup schedule.

### Install the SQL attempt schema

Copy the matching SQL into a reviewed application migration. Apply it once before you enable login. `sqlite.AttemptMigrations()` and `postgres.AttemptMigrations()` return a copy of the same SQL. Constructors never run or check migrations.

- **[SQLite](../store/sqlite/migrations/attempt/0001_initial.sql)** requires SQLite 3.35+ for `DELETE ... RETURNING`. Use a file-backed database. Set a bounded busy timeout on every connection. The tests use `modernc.org/sqlite` with `file:auth.db?_pragma=busy_timeout(5000)`. Writes take the lock with `BEGIN IMMEDIATE`.
- **[PostgreSQL](../store/postgres/migrations/attempt/0001_initial.sql)** works with `database/sql`, including `github.com/jackc/pgx/v5/stdlib`. Make the tables visible on every pooled connection. Keep the single `oidc_attempt_guard` row. Each start locks it, so cleanup, the capacity check, and the insert run one at a time. A callback consumes its attempt with one conditional delete on the primary.

```go
attempts, err := postgres.NewAttempts(postgres.AttemptsConfig{DB: db, Capacity: 1000})
if err != nil {
	return nil, err
}
cfg.Store = attempts
return login.New(ctx, cfg)
```

### Operations

- Use one capacity and the same provider configuration on every replica. Keep clocks synchronized. A configuration change can invalidate attempts in flight. Offer a fresh sign-in on `login.ReasonConfigChanged`.
- Every store rejects an expired attempt, even before cleanup runs. Starts reclaim expired space. To remove old SQL records during quiet periods, call `removed, err := attempts.Purge(ctx, time.Now())` from an existing scheduled job, for example every five minutes. Monitor errors and counts without recording row values.
- Limit starts at the application or the trusted edge. `login.Config.MaxPending` caps pending cookies per browser, 4 by default, as a usability limit. The store capacity protects against clients that omit cookies.
- During a rollout or rollback, keep the old callback and store available for outstanding attempts, or have users restart sign-in. Retire unused tables through your own migration process.

## Accounts and sessions

`sqlite.NewAccounts` and `postgres.NewAccounts` take an `AccountsConfig`. `DB` is required. `ReadDB` optionally serves reads outside transactions, such as session checks, `LookupID`, and `List`. It must see committed writes at once. Never point it at an asynchronous replica, because a revoked session would stay valid until the replica catches up.

```go
accounts, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db, ReadDB: readDB})
if err != nil {
	return err
}
```

`sqlite.AccountMigrations()` and `postgres.AccountMigrations()` return a copy of the ordered account steps. Apply each step once, in order, and record the count. See [apply migrations](cookbook/operations.md#apply-migrations). `sqlite.AccountsReady(ctx, db)` and `postgres.AccountsReady(ctx, db)` report whether the current steps ran. They check that `authkit_users`, with the step 2 `oidc_groups` column, `authkit_sessions`, `authkit_passkeys` and `authkit_ceremonies` exist as real tables. On PostgreSQL the tables must resolve through `search_path` to persistent regular or partitioned tables. Call one of them at startup to refuse to serve with an old schema.

`memory.NewAccounts()` keeps accounts and sessions in one process under one lock. It indexes accounts by username, email, OIDC identity, and link digest, so each `Get` is one map lookup. `Tx` holds the lock for the whole callback and records an undo step for each write. When the callback returns an error or panics, `Tx` replays the undo steps in reverse order, so no partial write survives. `memory.NewSessions()` is a standalone `account.SessionStore` with no user table.

## Passkeys and ceremonies

All three account stores implement `account.PasskeyStore`. An alternate store only needs this extension when passkeys are enabled. Return a snapshot from `GetPasskey` and provide an `account.PasskeyTx` inside `Store.Tx`. Serialize credential writes with the owning user row. Use a globally unique credential ID, scope all changes to that owner and relying party, and preserve the entire credential JSON including the authenticator counter and flags. Keep credential data and ceremony state private. Store only the digest of the browser binding.

A registration ceremony belongs to one account. A discoverable login has no account until verification. Both expire after five minutes. SQL stores use Unix milliseconds for this expiry. Reject collisions with `ErrConflict`. Atomically delete and return a live matching ceremony, or return `ErrNotFound` for a missing or expired record. The service commits consumption before verification. Starts and, when passkeys are enabled, `Service.Purge` reclaim expired rows. All built-in stores accept up to 4,096 pending ceremonies (`account.MaxPendingCeremonies`) and return `ErrUnavailable` at capacity. Serialize the capacity check and insert across writers. Deleting a user must remove their credentials and registration ceremonies in the same transaction. Exercise these guarantees with `storetest.TestPasskeys(t, a, b)` using two handles to one isolated database.

## Writing another store

### Pending logins

Implement [`login.AttemptStore`](../login/login.go). `Put` rejects a duplicate live key and returns `login.ErrFull` when the store is full. `Take` tells a missing attempt apart from a storage error. A successful `Take` removes and returns the matching live record in one atomic step. Exactly one caller may win across processes. An expiry equal to `now` counts as expired.

### Accounts

Implement [`account.Store`](../account/store.go). It has three methods.

```go
type Store interface {
	Get(ctx context.Context, by Lookup) (StoredUser, error)
	List(ctx context.Context) ([]StoredUser, error)
	Tx(ctx context.Context, fn func(AccountTx) error) error
}
```

- `Get` takes an `account.Lookup` with exactly one key: `ID`, `Username`, `Email`, `Issuer` together with `Subject`, or `LinkDigest`. It rejects an empty, incomplete, or ambiguous lookup. It returns `account.ErrNotFound` for a missing row.
- `List` returns independent copies ordered by username.
- `Tx` runs `fn` with exclusive access to the accounts it reads for update. It commits only when `fn` returns nil. On an error it rolls back every write and returns the error. Two concurrent transactions must never lose an update or redeem one link twice.
- `account.AccountTx` is valid only inside the callback. It has `Get`, `Create`, `Update`, `Delete`, and `PurgeLinks`. `Update` replaces the whole `StoredUser` by ID, including `Link` and `ResetAfter`. `Create` and `Update` return `account.ErrConflict` for a taken username, email, or OIDC identity.

`account.Service` builds every account change on `Tx`. A store holds no business rules, so link redemption, revision checks, and role checks stay in `account`.

### Sessions

Sessions need an [`account.SessionStore`](../account/store.go). Either `account.Config.Store` implements it, or you set `account.Config.Sessions` to a separate store. A set `Sessions` is always treated as separate, even when it points at the same backend as `Store`. `GetSession` returns `account.ErrNotFound` for a missing or expired session. `PurgeSessions` removes only expired sessions.

A store that keeps accounts and sessions together can implement two optional interfaces. `Service` uses them only when `Config.Sessions` is nil.

- `account.SessionTx` extends the `AccountTx` value passed to `Tx`. Session writes then share the account transaction, so a sign-in rotates the session in the same commit as the account read. Its `PurgeStaleSessions` also removes sessions of deleted accounts and sessions with a stale revision.
- `account.SessionAuthenticator` on the store resolves a live session and its enabled account with a matching revision in one read.

Without them, `Service` uses separate reads and writes and checks the account revision after it creates a session. The SQL `authkit_sessions` table references `authkit_users`, so a SQL session store must share a database with its account store. `memory.Accounts`, `sqlite.Accounts`, and `postgres.Accounts` implement both optional interfaces.

### Conformance suites

Run [`storetest.TestAccounts`](../store/storetest/accounts.go) on an account store. It checks the `Store` and `AccountTx` contract, including rollback of every write when the callback returns an error and when it panics. It also checks `SessionStore`, `SessionTx`, and `SessionAuthenticator` when the store implements them. Pass a factory that returns an isolated, empty store per subtest. Run [`storetest.TestSessions`](../store/storetest/accounts.go) on a standalone session store. Run [`storetest.TestAttempts`](../store/storetest/attempts.go) on an attempt store, with two handles on separate connections to one backend, so a process-local mutex cannot hide a race.
