# Contributing to authkit

Start with the [account cookbook](docs/cookbook), the [OIDC integration guide](docs/integration.md), and the [examples](examples). For a new helper, include a short example of the call site it simplifies and what happens on failure. Keep admission and authorization decisions visible in application code.

## Local checks

Use Go 1.26 or later. Run these commands from the repository root:

```sh
go mod verify
go mod tidy -diff
gofmt -l .
go vet ./...
go test -race -count=1 ./...
```

The demos are a separate module with their own [go.mod](examples/go.mod). It points at the root module with a `replace` directive, so a library change can break it. Check it as well:

```sh
cd examples
go mod tidy -diff
go vet ./...
go test -race -count=1 ./...
go build ./...
```

The `gofmt` and tidy checks print nothing when the tree is clean. Tests use local TLS servers, generated keys, and temporary SQLite files. No identity provider account is needed. See [testing](docs/testing.md) to use the same fixtures in another app.

## PostgreSQL tests

Set `AUTHKIT_TEST_POSTGRES` to a disposable test database. The test user needs permission to create schemas. Each SQL suite creates a randomly named schema and drops it during cleanup. The attempt tests use two independent connection pools. Never point the suite at application data.

```sh
go test -race -count=1 -v ./store/memory ./store/sqlite ./store/postgres
```

Without the variable, the PostgreSQL subtests skip. [CI](.github/workflows/test.yml) runs a temporary PostgreSQL service on both supported Go versions.

## Schema changes

- Add a new numbered file in both `store/sqlite/migrations` and `store/postgres/migrations`, under `account` or `attempt`. Never edit a released step.
- Explain in the file header what the step changes and how to apply it to a populated table.
- Update `AccountsReady` and the migration tests in each store package to match the new schema.
- Run the `store/storetest` suites against both engines.

## Changes to public behavior

- Add a regression test that checks the result and any observable side effects. Include rejection, cancellation, and replay cases where they apply.
- Keep the examples, the Go docs, the [configuration defaults](docs/integration.md), and the [storage instructions](docs/storage.md) in sync.
- Describe the effect on in-flight logins, callers, the schema, and rollback. Provide migration files for applications to review.
- Use synthetic identities. Leave tokens, private credentials, full HTTP traces, and personal data out of commits and issue reports.

See [AGENTS.md](AGENTS.md) for the package boundaries and security invariants.
