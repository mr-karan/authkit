# Contributing to authkit

Start with the [account cookbook](docs/cookbook), [OIDC integration guide](docs/integration.md) and [examples](examples). For a new helper, include a short example of the call site it simplifies and what happens on failure. Keep admission and authorization decisions visible in application code.

## Local checks

Use Go 1.26 or later. Run from the module root.

```sh
go mod verify
go mod tidy -diff
gofmt -l .
go vet ./...
go test -race -count=1 ./...
```

The format and tidy checks should print no changes. Tests use local TLS servers, generated keys and temporary SQLite files. No identity provider account is required. See [testing](docs/testing.md) to use the same fixtures in another app.

## PostgreSQL tests

Set `AUTHKIT_TEST_POSTGRES` to a **disposable test database**. The test user needs permission to create schemas. Each SQL suite creates a randomly named schema and drops it during cleanup. The attempt tests use two independent connection pools. Never point the suite at application data.

```sh
go test -race -count=1 -v -run 'TestStores|TestLifecycle' ./attempt ./account
```

Without the variable, the PostgreSQL subtests skip. [CI](.github/workflows/test.yml) supplies a temporary PostgreSQL service on both supported Go versions.

## Changes to public behavior

- Add a regression test that checks the result and any observable side effects. Include rejection, cancellation and replay cases where relevant.
- Keep examples, Go docs, [configuration defaults](docs/integration.md) and [storage instructions](docs/storage.md) in sync.
- Describe the effect on in-flight logins, callers, schema and rollback. Provide migration files for applications to review.
- Use synthetic identities. Leave tokens, private credentials, full HTTP traces and personal data out of commits and issue reports.

See [AGENTS.md](AGENTS.md) for the package boundaries and security invariants.
