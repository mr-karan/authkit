# Account cookbook

Use these recipes to add browser authentication to a Go app. Each app runs the same Go packages against **its own** database and cookies. For a shared identity across several products, connect them to the same OIDC provider. Installing this library does not create a central identity service.

[Run the demo](../../examples/accounts) · [Passwords and email](passwords.md) · [Sessions and permissions](access.md) · [Production checklist](operations.md)

## Pick the pieces you need

| Starting point | Recipe |
| --- | --- |
| New app with username and password | Mount the account service below. Invite the first administrator once. |
| SSO alongside password login | Add [a provider and callback](#add-oidc-to-the-same-application). Both sign-in methods create the same kind of session. |
| SSO only, with built-in sessions | Leave `Mailer` nil. Pre-provision OIDC subjects. The account routes expose logout only. |
| Existing user directory, sessions or multiple team roles | Keep your schema. Use [loginhttp](../integration.md) and supply your own admission callback. |
| A CLI or MCP client requests scoped API access | Use [browser sign-in before OAuth consent](../cli.md). The application issues and checks API credentials. |

## Try the whole flow locally

From this checkout, with Go 1.26 or later, run

```sh
go run ./examples/accounts
```

Open the invitation in the private mail directory printed at startup. Set a password for `admin`, sign in, invite a member and reset their password. The [walkthrough](../../examples/accounts) shows each step and expected result. It uses a disposable SQLite database and never sends external mail.

## Mount the account service

First include [account/schema.sql](../../account/schema.sql) in your app's migration process. It creates `authkit_users` and `authkit_sessions` on SQLite 3.35+ or PostgreSQL. The library exports the same SQL as `account.Schema`. Pass a migrated `*sql.DB` on the primary. Your program owns the database and driver.

This complete setup accepts a mail transport so tests can supply an inbox and deployments can use [SMTP](passwords.md#connect-an-smtp-relay).

```go
package web

import (
    "database/sql"
    "net/http"

    "github.com/mr-karan/authkit/account"
)

func Mount(mux *http.ServeMux, db *sql.DB, mail account.Mailer,
    reports http.Handler, onError func(error)) (*account.Service, error) {
    accounts, err := account.New(account.Config{
        DB: db, Origin: "https://reports.example.org", CookieName: "reports",
        Mailer: mail, OnError: onError,
        Roles: map[string][]string{
            "viewer": {"reports.read"},
            "admin":  {"reports.read", "reports.edit", "accounts.invite.viewer"},
        },
    })
    if err != nil {
        return nil, err
    }

    mux.Handle("/auth/", accounts.Routes())
    mux.Handle("GET /reports", accounts.Require("reports.read", reports))
    if mail != nil {
        mux.Handle("/admin/invite", accounts.InviteHandler("viewer"))
    }
    return accounts, nil
}
```

Call `accounts.Close()` after HTTP shutdown and before closing the DB. Add a home page at `/` for successful password logins and logout. Configure the public origin with no path or trailing slash. Enforce that host at the edge.

### Bootstrap the first administrator

Run this once in an operator-only setup command using the configured account service. Take the destination from a trusted operator. Do not leave a public first-user-wins endpoint or run it on every restart.

```go
if err := accounts.Invite(ctx, "owner", ownerEmail, "admin"); err != nil {
    return err
}
```

The recipient uses the emailed link and signs in at `/auth/login`. The admin can now visit `/admin/invite`. The server fixes the invited role to `viewer`. The browser only supplies a username and email address.

## Add OIDC to the same application

Use the [provider integration guide](../integration.md) to construct `client` with an exact issuer and registered callback. The pending OIDC store is separate from the account tables. For multiple replicas use a [shared attempt store](../storage.md). For the example below, register `https://reports.example.org/auth/callback`.

A trusted provisioning command creates an OIDC-only account with a known subject from the provider. Keep this step separate from request handling.

```go
id := login.ExternalID{Issuer: issuer, Subject: subject}
if err := accounts.ProvisionOIDC(ctx, "sam", "sam@example.org", "viewer", id); err != nil {
    return err
}
```

At startup, connect the verified callback to `accounts.SignInOIDC`.

```go
start, callback, err := loginhttp.New(client).Handlers("work", accounts.SignInOIDC, failed)
if err != nil {
    return err
}
mux.HandleFunc("GET /auth/sso", start)
mux.HandleFunc("GET /auth/callback", callback)
```

The more specific paths take precedence over `/auth/` on `http.ServeMux`. Define `failed` to handle [protocol failures](../integration.md#handle-failures), `account.ErrDenied` and `account.ErrUnavailable`. The [runnable example](../../examples/accounts/main.go) includes both registrations.

The account key is the exact issuer and subject. Provider email and groups never assign roles. A local account and an OIDC account cannot share a username or email in this schema. For explicit linking, multiple identities, JIT provisioning or domain admission, use a custom resolver with [loginhttp](../integration.md#admit-a-verified-identity).

## Continue with the recipes

1. [Configure SMTP, invite people, change and recover passwords](passwords.md).
2. [Protect a route, enforce object access, revoke sessions and disable an account](access.md).
3. [Set up rate limits, monitoring, cleanup, tests and a rollout](operations.md).
