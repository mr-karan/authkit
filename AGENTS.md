# Working on authkit

Authkit adds OIDC sign-in and optional built-in accounts to Go web apps. Start with the [README](README.md), the [integration guide](docs/integration.md), and the [account cookbook](docs/cookbook). Run library commands from the repository root. The demos are a separate module in [examples](examples), with its own [go.mod](examples/go.mod). Keep compatibility with the Go version in the root [go.mod](go.mod).

## Keep one implementation of the login flow

- Put protocol and claim checks in `login`. Use go-oidc and x/oauth2. Keep signing, JWT parsing, and PKCE primitives upstream.
- Put HTTP translation in `loginhttp`. `Web.Handlers` must call the same `Begin` and `Finish` methods as a custom integration. Preserve raw query bytes and duplicate cookie names. The optional start limiter lives in `loginhttp.Config`.
- Keep the `login.AttemptStore` interface and the `login.Attempt` record in `login`, so the dependency points one way. Implement attempt stores in `store/memory`, `store/sqlite`, and `store/postgres`.
- Keep `login` and `loginhttp` independent of `account`, `accounthttp`, `accountmail`, SQL drivers, and session managers. They return a verified identity. The app chooses the built-in accounts or its own admission and session code.
- Put the synthetic TLS issuer in `logintest`. Production packages never import test helpers or anything from `examples`.
- Keep OAuth consent, token issuance, refresh, and revocation outside the browser flow. See [CLI and API access](docs/cli.md).

## Keep account packages separate

- `account` owns the account lifecycle, global role checks, and sessions. `account.Service` runs synchronously. It starts no goroutines and has no `Close` method. `Config.Roles` is optional. A nil map grants no actions.
- `account` defines the storage contracts. `Store` and `AccountTx` hold accounts. `SessionStore` holds sessions. A combined store may also implement `SessionTx`, to write sessions in the account transaction, and `SessionAuthenticator`, to load a session and its account in one read.
- Keep `database/sql` and SQL drivers out of `account`. `account` calls `golang.org/x/crypto/argon2` directly for its default hasher.
- `accounthttp` owns browser forms, routes, `Require`, `RequireLogin`, and `InviteHandler`. Registration helpers return an error for bad configuration and never panic. Form posts count per client in `RateLimits.Limiter`. Password attempts also count per username in `RateLimits.UsernameLimiter`. When recovery is enabled, `accounthttp.New` starts one reset mail worker. `Web.Shutdown(ctx)` drains it and `Web.Close()` cancels it.
- `accountcli` runs administrative commands against an `account.Service`. It never reads a password from arguments and never prints a secret.
- Keep `accountmail` optional. Use a synthetic inbox and a loopback TLS relay in tests. Never send a real invitation or recovery message from a test or a demo.
- Put the `Limiter` interface and the in-memory `Memory` limiter in `ratelimit`. It imports only the standard library.

## Keep the stores consistent

- `store/memory` holds accounts, standalone sessions, and attempts with no external storage dependencies. `Accounts.Tx` records an undo step for every write and runs them in reverse when the callback fails.
- `store/sqlite` and `store/postgres` share queries in `internal/sqlstore`. Each exposes `NewAccounts(AccountsConfig)`, `NewAttempts(AttemptsConfig)`, and `AccountsReady`.
- `AccountMigrations()` and `AttemptMigrations()` return a fresh copy of the embedded steps on each call, so a caller cannot change the shared list.
- Append a schema change as a new numbered file in both `store/sqlite/migrations/account` and `store/postgres/migrations/account`, or in both `migrations/attempt` directories. Never edit a released step. Keep application foreign keys and rows intact on both engines.
- Run the `store/storetest` suites against every store. For SQL, use independent connections.

## Keep account operations safe

- Both login methods use the same session path. Object ownership, tenant membership, and privileged administrative decisions stay in the app.
- Bind each OIDC account to the exact issuer and subject, whether provisioned ahead of time or created through the app's `account.Admit` hook. The app decides admission and role. The account service stores the decision and never derives a role. Email equality never links credentials. A reset cannot create a password for an OIDC or pending account.
- Check the link digest, purpose, lifecycle state, and expiry in the same conditional write that consumes the link. A password change invalidates sessions in that write. Keep the concurrent redemption tests on both SQL engines.
- Keep tokens out of queries, logs, errors, and audit events. Preserve generic recovery responses, bounded hashing and queue limits, same-origin form checks, and mandatory TLS for mail.
- Update the [accounts demo](examples/accounts) and the [operations guide](docs/cookbook/operations.md) when defaults, tables, or the public HTTP contract change.

## Design a helper from a caller's problem

1. Show the repeated code at two call sites, or a concrete mistake that a safe default prevents.
2. Write the shortest clear call in the guide. Include the failure case. Prefer one complete operation that keeps the security checks together.
3. Define the empty, missing, false, malformed, and error behavior. Keep access decisions explicit at the call site.
4. Implement the behavior once. Add a public API example that compiles and a test that fails if the safety check is removed.

For example, `VerifiedEmail` checks the address and the verification claim together. The app decides whether the address qualifies. `DomainIn` returns false for an empty list. An app that allows everyone must write that choice itself.

## Protect the boundaries

- Reject untrusted callback destinations, malformed or duplicate parameters, wrong browsers, expired attempts, and mismatched subjects. Consume a matching attempt exactly once before the code exchange.
- Keep secrets, codes, raw tokens, cookies, provider bodies, and account details out of logs, fixtures, errors, and examples. Use synthetic users and loopback test providers.
- Keep each verified claim tied to its source. A UserInfo field cannot satisfy a requirement for a signed ID token field.
- Report a failure to read keys or write storage separately from an identity rejection. Never grant access on an error.
- Supply migration files for review. Library work never migrates a consumer's data or changes its settings.

## Verify and document changes

Format changed files with `gofmt`. Then run these commands:

```sh
go vet ./...
go test -race ./...
cd examples && go vet ./... && go test -race ./... && go build ./...
```

Report which suites ran. Use isolated databases for the store conformance tests.

- For a new store, run the `store/storetest` suites for collision, capacity, expiry, and concurrent `Take`.
- For an HTTP change, exercise both the convenience handlers and the custom handlers. Assert the redirect, the cookies, the exchange count, and the session callback count on success and on failure.
- For a public API change, update the guide, the Go documentation, and the examples together. Document every new configuration field, migration, default, and rollback consequence.
- Keep app-specific scenarios in the app's own integration suite. Check a consumer's integration tests before you claim compatibility.

## Working agreement

Follow the [local checks](CONTRIBUTING.md#local-checks) before you submit a change. Use a disposable database for PostgreSQL, and say when that suite was skipped. Review the staged diff for secrets and unrelated files. Never run consumer migrations, publish a release, commit, or push without an explicit request.
