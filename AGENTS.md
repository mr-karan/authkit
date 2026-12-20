# Working on authkit

Authkit supports OIDC and optional SQL-backed accounts for Go web apps. Read the [account cookbook](docs/cookbook) for password, mail and access changes. Start with the [README](README.md), [integration guide](docs/integration.md) and [working example](examples/web). Run commands from the module root. Keep compatibility with the Go version in [go.mod](go.mod).

## Keep one implementation of the login flow

- Put protocol and claim checks in `login`. Use go-oidc and x/oauth2. Keep signing, JWT parsing and PKCE primitives upstream.
- Put HTTP translation in `loginhttp`. Handlers must call the same Begin and Finish methods as a custom integration. Preserve raw query bytes and duplicate cookie names.
- Put pending login and account stores in `store/memory`, `store/sqlite`, and `store/postgres` (sharing SQL queries in `internal/sqlstore`). Keep the `AttemptStore` interface and record types in `login` so the dependency points one way. Keep SQL drivers and `database/sql` out of `login` and `account`.
- Put rate-limit interfaces and the in-memory default in `ratelimit` (stdlib only).
- Keep the OIDC packages independent. They return a verified identity. The application can select the optional account service or provide its own admission and session code. Avoid application imports, vendor-specific account models and framework dependencies in the core.
- Put synthetic TLS issuer behavior in `logintest`. Production packages must never import test helpers or example dependencies.
- Keep OAuth consent, issuance, refresh and revocation outside the browser flow. See [CLI and API access](docs/cli.md).

## Keep account operations consistent

- Put local account lifecycle, global role checks and session management in `account`. Both login methods must use the same session path. Leave object ownership, tenant membership and privileged administrative decisions in the application.
- Keep `accountmail` optional. Use a synthetic inbox and a loopback TLS relay in tests. Never send real invitations or recovery messages from a test or demo.
- Bind OIDC accounts to the exact issuer and subject, whether pre-provisioned or created through the application's admission hook. The application decides admission and role. The account service stores the decision and never derives a role itself. Email equality never links credentials. A reset cannot create a password for an OIDC or pending account.
- Verify link digest, purpose, lifecycle state and expiry in the same conditional write that consumes the link. Password changes invalidate sessions in that write. Retain tests for concurrent redemption on both SQL engines.
- Keep tokens out of queries, logs, errors and audit events. Preserve generic recovery responses, bounded hashing and queue limits, same-origin form checks and mandatory TLS for mail.
- Append schema changes as a new numbered file in both `store/sqlite/migrations/account` and `store/postgres/migrations/account` (or `migrations/attempt`). Never edit a released step. Keep application foreign keys and rows intact on both engines.
- Update the [demo](examples/accounts) and [operations guide](docs/cookbook/operations.md) when the defaults, tables or public HTTP contract change.

## Design a helper from a caller's problem

1. Show the repeated code at two call sites or a concrete mistake a safe default prevents.
2. Write the shortest clear call in the guide. Include the failure case. Prefer one complete operation that keeps security checks together.
3. Give the helper precise empty, missing, false, malformed and error behavior. Keep decisions about access explicit at the call site.
4. Implement the behavior once. Add a public API example that compiles and a test that fails if the safety check is removed.

For example, VerifiedEmail checks the address and verification claim together. An application decides whether the address qualifies. DomainIn returns false for an empty list. An application that allows everyone must express that choice itself.

## Protect the boundaries

- Reject untrusted callback destinations, malformed or duplicate parameters, wrong browsers, expired attempts and mismatched subjects. Consume a matching attempt exactly once before exchange.
- Keep secrets, codes, raw tokens, cookies, provider bodies and account details out of logs, fixtures, errors and examples. Use synthetic users and ephemeral loopback test providers.
- Keep verified claims tied to their source. A UserInfo field cannot satisfy a requirement for a signed ID token field.
- Treat failures to read keys or write storage separately from identity rejection. Never grant access on an error.
- Supply migration files for review. Do not migrate a consumer's data or change its application settings as a side effect of library work.

## Verify and document changes

Format changed files with `gofmt`, then run `go vet ./...` and `go test -race ./...` from the module root. Report which suites actually ran. Use isolated test databases for store conformance tests.

- For any new store, run the same collision, capacity, expiry and concurrent Take tests. For SQL, use independent connections.
- For HTTP changes, exercise the convenience and custom handlers. Assert the redirect, cookies, exchange count and session callback count on success and failure.
- For public API changes, update the guide, Go documentation and executable examples together. Document any new configuration, migration, default or rollback consequence.
- Keep application-specific scenarios in the application's integration suite. Check a consumer's integration tests before claiming compatibility.

## Working agreement

Follow the [local checks](CONTRIBUTING.md#local-checks) before submitting changes. Use a disposable database for PostgreSQL and say when that suite was skipped. Review the staged diff for secrets and unrelated files. Never run consumer migrations, publish a release, commit or push without an explicit request.
