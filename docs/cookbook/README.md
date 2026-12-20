# Account cookbook

These recipes show how to combine authkit packages for browser login, sessions and access control. Each Go app manages its own database and cookies. For a shared identity across several products, connect them to the same OIDC provider.

[Run the demo](../../examples/accounts) · [Passwords and email](passwords.md) · [Sessions and permissions](access.md) · [Production checklist](operations.md)

## Pick the pieces you need

| Starting point | Recipe |
| --- | --- |
| New app with username and password | Mount the account service below. Create the first administrator from your app's command line. |
| SSO alongside password login | Follow [password and OIDC on one account store](#password-and-oidc-on-one-account-store). Both sign-in methods create the same kind of session. |
| SSO only, with built-in sessions | Leave `Passwords` off. Admit identities with an [admission hook](#add-oidc-to-the-same-application) or pre-provision exact subjects. |
| Existing user directory, sessions or multiple team roles | Keep your schema. Use [loginhttp](../integration.md) and supply your own admission callback. |
| A CLI or MCP client requests scoped API access | Use [browser sign-in before OAuth consent](../cli.md). The application issues and checks API credentials. |

## Try the whole flow locally

From this checkout, with Go 1.26 or later, run

```sh
go run ./examples/accounts
```

Open the invitation in the private mail directory printed at startup. Set a password for `admin`, sign in, invite a member and reset their password. The [walkthrough](../../examples/accounts) shows each step and expected result. It uses a disposable SQLite database and never sends external mail.

## Mount the account service

First add the steps in `sqlite.AccountMigrations` or `postgres.AccountMigrations` to your app's migration process, in order, and record how many have run. A later release only appends steps, so an upgrade applies the new ones. The same SQL is in [store/sqlite/migrations/account](../../store/sqlite/migrations/account) and [store/postgres/migrations/account](../../store/postgres/migrations/account) for review. On SQLite, step 2 rebuilds `authkit_users`. If it already has rows, apply step 2 with foreign keys off, and in every case drop and recreate your views, triggers and indexes that name it in the same transaction, as [the operations guide](operations.md#apply-migrations) describes. A fresh install without such objects needs nothing special. The steps create `authkit_users` and `authkit_sessions` on SQLite 3.35+ or PostgreSQL. Pass a migrated `*sql.DB` to `sqlite.NewAccounts` or `postgres.NewAccounts`. Your program owns the database and driver.

This setup enables passwords and accepts an optional mail transport, so tests can supply an inbox and deployments can use [SMTP](passwords.md#connect-an-smtp-relay).

```go
package web

import (
    "database/sql"
    "net/http"

    "github.com/mr-karan/authkit/account"
    "github.com/mr-karan/authkit/store/sqlite"
)

func Mount(mux *http.ServeMux, db *sql.DB, mail account.Mailer,
    reports http.Handler, onError func(error)) (*account.Service, error) {
    store, err := sqlite.NewAccounts(db)
    if err != nil {
        return nil, err
    }
    accounts, err := account.New(account.Config{
        Store: store, Origin: "https://reports.example.org", CookieName: "reports",
        Passwords: true, Mailer: mail, OnError: onError,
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

Call `accounts.Close()` after HTTP shutdown and before closing the DB. Add a home page at `/` for successful password logins and logout, or set `Fallback` and `AfterLogout`. Configure the public origin with no path or trailing slash. Enforce that host at the edge.

| Setting | Effect |
| --- | --- |
| `Passwords` | Password sign-in, `/auth/login`, `/auth/change` and sessions of local accounts. Administrators set passwords. No mail server is needed. |
| `Mailer` | Adds email invitations and password recovery. Requires `Passwords`. |
| `SessionLifetime` | Session length without sliding renewal. Default eight hours, between one minute and 30 days. |
| `ReturnPrefix`, `Fallback`, `AfterLogout` | Where password sign-in may return to, where it goes otherwise, and where sign-out goes. Defaults `/`. |
| `Render` | Your own templates for every account page and refusal. See [the recipe below](#password-and-oidc-on-one-account-store). |
| `OnEvent` | An audit hook for sign-ins and account changes. |
| `ReadDB` | A second pool for session checks, such as a read-only SQLite pool on the same file. Never an asynchronous replica. |
| `Development` | Permits `http://` origins on 127.0.0.1, localhost or [::1]. |

### Bootstrap the first administrator

Mount [accountcli](../../accountcli) as a subcommand of your program, opened with the same configuration as the server. Keep it out of any HTTP route.

```go
if len(os.Args) > 1 && os.Args[1] == "user" {
    err := accountcli.Run(ctx, accounts, os.Args[2:], os.Stdin, os.Stdout)
    if errors.Is(err, accountcli.ErrUsage) {
        fmt.Fprintf(os.Stderr, "%s\n\n%s", err, accountcli.Usage)
        os.Exit(2)
    }
    if err != nil {
        log.Fatal(err)
    }
    return
}
```

Then create the administrator. The password comes from standard input or a file, never from an argument, and nothing prints it. `--if-absent` makes the command safe to repeat in a container entrypoint.

```sh
reports user add --role admin --email owner@example.org \
    --password-file /run/secrets/owner-password --if-absent owner
reports user list
```

`passwd`, `role`, `disable`, `enable`, `revoke` and `delete` take a username. `passwd` ends every session of the account. Command and validation failures returned by `accountcli.Run` are `*accountcli.Error` values carrying a single-line `Reason` (no embedded command list or duplicate wrapped suffix), `Usage` flag (matching `errors.Is(err, accountcli.ErrUsage)`), and optional wrapped `Err`; stdout write errors are returned as-is. Print `accountcli.Usage` alongside usage errors if you want the command list shown. With a mailer, you can instead invite the first administrator from the same command:

```go
if err := accounts.Invite(ctx, "owner", ownerEmail, "admin"); err != nil {
    return err
}
```

The recipient signs in at `/auth/login`. The admin can now visit `/admin/invite`. The server fixes the invited role to `viewer`. The browser only supplies a username and email address. Do not leave a public first-user-wins endpoint.

## Add OIDC to the same application

Use the [provider integration guide](../integration.md) to construct `client` with an exact issuer and registered callback. The pending OIDC store is separate from the account tables. For multiple replicas use a [shared attempt store](../storage.md). For the example below, register `https://reports.example.org/auth/callback`.

`AdmitOIDC` turns your admission policy into the `signIn` hook. The hook sees the verified identity and returns an `account.Admission`. Return an error to refuse. Your error reaches the failure handler unchanged and no session starts.

```go
admit := func(ctx context.Context, id login.Identity) (account.Admission, error) {
    email, ok := id.VerifiedEmail()
    if !ok || !login.DomainIn(email, []string{"example.org"}) {
        return account.Admission{}, errNotAdmitted
    }
    groups, _ := id.ClaimStrings("groups")
    role := "viewer"
    if slices.Contains(groups, "report-admins") {
        role = "admin"
    }
    return account.Admission{
        Username: strings.Split(email, "@")[0], Email: email,
        Role: role, Groups: groups, Create: true,
    }, nil
}
start, callback, err := loginhttp.New(client).WithStartLimit(10, 50).
    Handlers("work", accounts.AdmitOIDC(admit), failed)
if err != nil {
    return err
}
mux.HandleFunc("GET /auth/sso", start)
mux.HandleFunc("GET /auth/callback", callback)
```

`WithStartLimit(10, 50)` is one token bucket shared by every visitor in this process. It caps the load that sign-in starts put on the attempt store and the provider, not abuse: one client can spend the whole budget and lock everyone else out of SSO for a moment. Pair it with a per-IP limit at your proxy or edge.

The more specific paths take precedence over `/auth/` on `http.ServeMux`. Define `failed` to handle [protocol failures](../integration.md#handle-failures), your own admission errors, `account.ErrDenied` (match `*account.RefusedError` with `errors.As` for server-side handling of the `Reason` emitted on `EventLoginFailed`; its `Error()` stays generic, and `SignInPassword` collapses denied sign-ins to `ReasonCredentials`), `account.ErrConflict` and `account.ErrUnavailable`. Apps validating config or deriving admission fields can reuse `account.NormalizeEmail`, `account.NormalizeUsername` (`account.MaxUsernameLength`), `account.ValidGroup` (`account.MaxGroups`, `account.MaxGroupLength`), and `account.ParseOrigin` so rules match `account` exactly.

- **The key is the exact issuer and subject.** Email equality never links an OIDC identity to another account.
- **The first sign-in creates the account** when `Create` is true, with `Username` and `Role`. Without `Create`, only accounts created earlier with `ProvisionOIDC` or `accountcli add --oidc-subject` are admitted.
- **Each sign-in refreshes** the stored email and groups. A non-empty `Role` replaces the stored role. An empty `Role` keeps it, so a role set with `accountcli role` survives. The username never changes.
- **A disabled account stays out**, whatever the hook returns.
- **Uniqueness.** Usernames are unique across all accounts. An email address, when present, is unique across all accounts. OIDC accounts may have no email, and any number of them can lack one. Local accounts always have one. A taken username or email refuses the sign-in with `account.ErrConflict`. Choose usernames that cannot collide with local accounts, or handle the conflict in `failed`.
- **Groups are data.** `User.Groups` holds the snapshot from the last sign-in. Use it in your own access checks. It changes only when the person signs in again.

To keep pre-provisioning only, pass `accounts.SignInOIDC` instead. It admits exact subjects created with `ProvisionOIDC`. It stores no groups and clears any snapshot an earlier `AdmitOIDC` sign-in stored, so `User.Groups` is nil.

## Password and OIDC on one account store

This recipe offers both methods on one branded login page, returns people to the page they asked for, sends a signed-out browser to that page, guards your own forms and records an audit trail. Combine it with the `admit` hook above.

```go
store, err := sqlite.NewAccounts(db, sqlite.WithReadDB(readDB))
accounts, err := account.New(account.Config{
    Store: store,
    Origin: "https://reports.example.org", CookieName: "reports",
    Passwords: true, SessionLifetime: 12 * time.Hour,
    ReturnPrefix: "/", Fallback: "/reports", AfterLogout: "/signed-out",
    Roles: map[string][]string{
        "viewer": {"reports.read"},
        "admin":  {"reports.read", "reports.edit"},
    },
    Render: func(w http.ResponseWriter, r *http.Request, p account.Page) {
        if p.Kind == account.PageError && p.Status == http.StatusUnauthorized {
            http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(p.Next), http.StatusSeeOther)
            return
        }
        w.Header().Set("Content-Type", "text/html; charset=utf-8")
        w.Header().Set("Content-Security-Policy",
            "default-src 'self'; script-src 'nonce-"+p.Nonce+"'; frame-ancestors 'none'")
        w.WriteHeader(p.Status)
        _ = pages.ExecuteTemplate(w, "account.html", p)
    },
    OnEvent: func(ctx context.Context, e account.Event) {
        slog.InfoContext(ctx, "auth", "kind", e.Kind, "method", e.Method,
            "user", e.UserID, "reason", e.Reason)
    },
})
```

The `account.html` template switches on `.Kind`. The login page posts the password form to `/auth/login` with the return path, and links the SSO start with the same path. `html/template` escapes both.

```html
{{if eq .Kind "login"}}
  {{with .Message}}<p role="alert">{{.}}</p>{{end}}
  {{if .Passwords}}
  <form method="post" action="/auth/login">
    <input type="hidden" name="next" value="{{.Next}}">
    <input name="username" autocomplete="username" required>
    <input name="password" type="password" autocomplete="current-password" required>
    <button>Sign in</button>
  </form>
  {{end}}
  <a href="/auth/sso?next={{.Next}}">Sign in with SSO</a>
{{else if eq .Kind "logout"}}
  <form method="post" action="/auth/logout"><button>Sign out</button></form>
{{else}}
  <h1>{{.Title}}</h1><p>{{.Message}}</p>
{{end}}
```

- **Pages.** `Render` receives every account page, named by the `account.PageKind` constants: `PageLogin`, `PageLogout`, `PageChange`, `PageForgot`, `PageInvite`, `PageReset`, `PageSend` and `PageError`. Write `p.Status`. A failed form comes back with its status and a generic `Message`. With `Render`, `GET /auth/login` is served even when `Passwords` is off, so an SSO-only app can use the same page. The `invite` and `reset` pages set `Link`: copy the built-in fragment script with `p.Nonce`.
- **Return path.** `/auth/login?next=` and the posted `next` field pass through `login.ReturnPath` with `ReturnPrefix` and `Fallback`. Absolute URLs, `//host` paths, backslashes, dot segments, encoded slashes and control characters fall back. Give the OIDC provider the same `ReturnPrefix`.
- **Refusals.** `Require` and `RequireLogin` render `error` pages with 401, 403 or 503. `Next` holds the refused GET path, so the redirect above returns there after sign-in.
- **Your own handlers.** Wrap state-changing handlers that call `Authenticate` in `accounts.Protect`. It requires one exact `Origin` on unsafe methods and refuses cross-site `Sec-Fetch-Site`.

```go
mux.Handle("POST /reports/{id}/archive", accounts.Protect(http.HandlerFunc(
    func(w http.ResponseWriter, r *http.Request) {
        user, err := accounts.Authenticate(r)
        if err != nil || !user.Can("reports.edit") {
            http.Error(w, "Forbidden", http.StatusForbidden)
            return
        }
        // archive the report for user.ID
    })))
```

- **Audit.** `OnEvent` receives an `account.Event` with an `EventKind` (`EventLogin`, `EventLoginFailed`, `EventLogout`, `EventCreated`, `EventInvited`, `EventPasswordSet`, `EventRoleChanged`, `EventRevoked`, `EventDisabled`, `EventEnabled` or `EventDeleted`), the method, account, time and a `Reason` constant. The constants in [account/codes.go](../../account/codes.go) list every value. Events never carry passwords, cookies, tokens, link secrets or email addresses. A failed password sign-in names the account only when the username matched one. The hook runs synchronously after the change commits, so keep it fast.

## Continue with the recipes

1. [Configure SMTP, invite people, change and recover passwords](passwords.md).
2. [Protect a route, enforce object access, revoke sessions and disable an account](access.md).
3. [Set up rate limits, monitoring, cleanup, tests and a rollout](operations.md).
