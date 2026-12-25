# Account cookbook

These recipes combine authkit packages for browser login, sessions, and access control. Each Go app manages its own database and cookies. To share one identity across several products, connect them to the same OIDC provider.

[Run the demo](../../examples/accounts) · [Passwords and email](passwords.md) · [Sessions and permissions](access.md) · [Production checklist](operations.md)

## Pick the pieces you need

| Starting point | Recipe |
| --- | --- |
| New app with username and password | Mount the account service below. Create the first administrator from your app's command line. |
| Username-free sign-in | [Register and manage passkeys](passkeys.md) from an authenticated session. |
| SSO beside password login | Follow [password and OIDC on one account store](#password-and-oidc-on-one-account-store). Both sign-in methods create the same kind of session. |
| SSO only, with built-in sessions | Leave `Passwords` off. Admit identities with an [admission hook](#add-oidc-to-the-same-application) or provision exact subjects ahead of time. |
| Existing user directory, sessions, or several team roles | Keep your schema. Use [loginhttp](../integration.md) and supply your own admission callback. |
| A CLI or MCP client requests scoped API access | Use [browser sign-in before OAuth consent](../cli.md). The application issues and checks API credentials. |

## Try the whole flow locally

The examples have their own Go module. From this checkout, with Go 1.26 or later, run this command.

```sh
cd examples && go run ./accounts
```

Open the invitation in the private mail directory that the demo prints at startup. Set a password for `admin`, sign in, invite a member, and reset their password. The [walkthrough](../../examples/accounts) shows each step and its expected result. The demo uses a disposable SQLite database and never sends external mail.

## Mount the account service

The account packages split into two parts.

- `account.Service` holds accounts, sessions, passwords, and mail. It runs every operation on the caller's goroutine, starts no goroutines, and has no `Close` method.
- `accounthttp.Web` serves the browser forms and the access checks for one `account.Service`. It owns the return paths, page rendering, form rate limits, and the reset request queue.

First add the steps from `sqlite.AccountMigrations()` or `postgres.AccountMigrations()` to your app's migration process, in order, and record how many have run. A later release only appends steps, so an upgrade applies the new ones. The same SQL is in [store/sqlite/migrations/account](../../store/sqlite/migrations/account) and [store/postgres/migrations/account](../../store/postgres/migrations/account) for review. On SQLite, step 2 rebuilds `authkit_users`. If that table already has rows, apply step 2 with foreign keys off. In every case, drop and recreate your views, triggers, and indexes that name it in the same transaction, as [the operations guide](operations.md#apply-migrations) describes. A fresh install without such objects needs nothing special. The steps create `authkit_users`, `authkit_sessions`, `authkit_passkeys` and `authkit_ceremonies` on SQLite 3.35+ or PostgreSQL. Pass the migrated `*sql.DB` to `sqlite.NewAccounts` or `postgres.NewAccounts`. Your program owns the database and the driver.

This setup turns on passwords and accepts an optional mail transport. Tests can supply an inbox, and deployments can use [SMTP](passwords.md#connect-an-smtp-relay).

```go
package web

import (
	"database/sql"
	"net/http"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/store/sqlite"
)

func Mount(mux *http.ServeMux, db *sql.DB, mail account.Mailer,
	reports http.Handler, onError func(error)) (*account.Service, *accounthttp.Web, error) {
	store, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
	if err != nil {
		return nil, nil, err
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
		return nil, nil, err
	}
	web, err := accounthttp.New(accounthttp.Config{Accounts: accounts, OnError: onError})
	if err != nil {
		return nil, nil, err
	}
	protected, err := web.Require("reports.read", reports)
	if err != nil {
		_ = web.Close()
		return nil, nil, err
	}

	mux.Handle("/auth/", web.Routes())
	mux.Handle("GET /reports", protected)
	if mail != nil {
		invite, err := web.InviteHandler("viewer")
		if err != nil {
			_ = web.Close()
			return nil, nil, err
		}
		mux.Handle("/admin/invite", invite)
	}
	return accounts, web, nil
}
```

`web.Require`, `web.InviteHandler`, and `web.Handler` return an error at registration for a bad configuration. `Require` refuses a nil handler and an action that no role grants. `InviteHandler` needs a `Mailer` and a configured role.

With a `Mailer`, `accounthttp.New` starts one worker for reset requests. After HTTP shutdown, call `web.Shutdown(ctx)` to finish queued requests, or `web.Close()` to drop them. Do this before you close the database. Without a `Mailer`, both calls return at once.

Add a home page at `/` for successful password logins and for logout, or set `Fallback` and `AfterLogout`. Configure the public origin with no path and no trailing slash. Enforce that host at the edge.

| `account.Config` field | Effect |
| --- | --- |
| `Passwords` | Password sign-in for local accounts, `/auth/login`, `/auth/change`, and sessions of local accounts. Administrators set passwords. No mail server is needed. |
| `Mailer` | Adds email invitations and password recovery. Requires `Passwords`. |
| `Roles` | Maps each role to exact actions. Nil turns off role checks and grants no actions, so only `RequireLogin` applies. A role is then optional and is not checked against a list. |
| `SessionLifetime` | Session length without sliding renewal. The default is eight hours. Other values lie between one minute and 30 days. |
| `BasePath` | Prefix for the account routes and for links in mail. The default is `/auth`. |
| `OnEvent` | Audit hook for sign-ins and account changes. |
| `OnError` | Receives delivery failures for password change notices. |
| `Development` | Permits `http://` origins on 127.0.0.1, localhost, or [::1]. |

| `accounthttp.Config` field | Effect |
| --- | --- |
| `ReturnPrefix`, `Fallback`, `AfterLogout` | Where password sign-in may return to, where it goes otherwise, and where sign-out goes. `ReturnPrefix` and `AfterLogout` default to `/`. `Fallback` defaults to `ReturnPrefix`. |
| `Render` | Your own templates for every account page and refusal. See [the recipe below](#password-and-oidc-on-one-account-store). |
| `Limits` | Form rate limits as an `accounthttp.RateLimits`. See [operating limits](operations.md#operating-limits). |
| `OnError` | Receives throttled, dropped, and failed reset requests. |

For a second database pool, such as a read-only SQLite pool on the same file, set `ReadDB` in `sqlite.AccountsConfig` or `postgres.AccountsConfig`. Never use an asynchronous replica.

### Bootstrap the first administrator

Mount [accountcli](../../accountcli) as a subcommand of your program. Open it with the same configuration as the server. Keep it off every HTTP route.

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

Then create the administrator. The password comes from standard input or a file, never from an argument, and the command never prints it. `--if-absent` makes the command safe to repeat in a container entrypoint. `--role` is required when `Config.Roles` is set and optional when it is nil.

```sh
reports user add --role admin --email owner@example.org \
	--password-file /run/secrets/owner-password --if-absent owner
reports user list
```

`passwd`, `role`, `disable`, `enable`, `revoke`, and `delete` take a username. `passwd` ends every session of the account. `accountcli.Run` returns command and validation failures as `*accountcli.Error`. Its `Reason` is one user-facing line with no command list and no wrapped error text. `Usage` is true for a malformed command, which also matches `errors.Is(err, accountcli.ErrUsage)`. `Err` holds the wrapped cause, if any. Errors from writing to stdout come back unchanged. Print `accountcli.Usage` beside a usage error to show the command list.

With a mailer, you can instead invite the first administrator from the same command.

```go
if err := accounts.Invite(ctx, "owner", ownerEmail, "admin"); err != nil {
	return err
}
```

The recipient signs in at `/auth/login`. The admin can now visit `/admin/invite`. The server fixes the invited role to `viewer`. The browser supplies only a username and an email address. Never leave a public endpoint where the first visitor becomes the administrator.

## Add OIDC to the same application

Use the [provider integration guide](../integration.md) to construct `client` with an exact issuer and a registered callback. The pending OIDC store is separate from the account tables. For several replicas, use a [shared attempt store](../storage.md). For the example below, register `https://reports.example.org/auth/callback`.

`AdmitOIDC` turns your admission policy into the `loginhttp.SignIn` hook. The hook sees the verified identity and returns an `account.Admission`. Return an error to refuse. Your error reaches the failure handler unchanged, and no session starts.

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
	name, _, _ := strings.Cut(email, "@")
	return account.Admission{
		Username: name, Email: email,
		Role: role, Groups: groups, Create: true,
	}, nil
}
limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{})
if err != nil {
	return err
}
sso, err := loginhttp.New(loginhttp.Config{
	Client: client, Limiter: limiter, Limit: 50, Window: time.Minute,
})
if err != nil {
	return err
}
start, callback, err := sso.Handlers("work", accounts.AdmitOIDC(admit), failed)
if err != nil {
	return err
}
mux.HandleFunc("GET /auth/sso", start)
mux.HandleFunc("GET /auth/callback", callback)
```

Without `ClientKey`, the limit is one window shared by every visitor in this process. It caps the load that sign-in starts put on the attempt store and the provider. It does not stop abuse, because one client can spend the whole budget and lock everyone else out of SSO until the window ends. Set `ClientKey` to a trusted client address for a separate window per client, and keep a per-IP limit at your proxy or edge.

On `http.ServeMux`, the more specific paths take precedence over `/auth/`. Define `failed` to handle these errors.

- [Protocol failures](../integration.md#handle-failures) from `login`.
- Your own admission errors, which `AdmitOIDC` passes through unchanged.
- `account.ErrDenied`. Match `*account.RefusedError` with `errors.As` to read its `Reason` on the server. It is the same reason that `EventLoginFailed` records. `Error()` stays generic, and `SignInPassword` reports every denied sign-in as `ReasonCredentials`.
- `account.ErrConflict` and `account.ErrUnavailable`.

To check configuration or derive admission fields with the same rules as `account`, call `account.NormalizeEmail`, `account.NormalizeUsername` with `account.MaxUsernameLength`, `account.ValidGroup` with `account.MaxGroups` and `account.MaxGroupLength`, and `account.ParseOrigin`. `ParseOrigin` accepts an explicit port only as a decimal from 1 to 65535 with no leading zero.

- **The key is the exact issuer and subject.** Email equality never links an OIDC identity to another account.
- **The first sign-in creates the account** when `Create` is true, with `Username` and `Role`. Without `Create`, only accounts created earlier with `ProvisionOIDC` or `accountcli add --oidc-subject` are admitted.
- **Each sign-in refreshes** the stored email and groups. A non-empty `Role` replaces the stored role. An empty `Role` keeps it, so a role set with `accountcli role` survives. The username never changes.
- **A disabled account stays out**, whatever the hook returns.
- **Uniqueness.** Usernames are unique across all accounts. An email address, when present, is unique across all accounts. OIDC accounts may have no email, and any number of them can lack one. Local accounts always have one. A taken username or email refuses the sign-in with `account.ErrConflict`. Choose usernames that cannot collide with local accounts, or handle the conflict in `failed`.
- **Groups are data.** `User.Groups` holds the snapshot from the last sign-in. Use it in your own access checks. It changes only when the person signs in again.

To admit only provisioned subjects, pass `accounts.SignInOIDC` instead. It admits exact subjects created with `ProvisionOIDC`. It stores no groups and clears any snapshot from an earlier `AdmitOIDC` sign-in, so `User.Groups` is nil.

## Password and OIDC on one account store

This recipe offers both methods on one branded login page and returns people to the page they asked for. It sends a signed-out browser to that page, guards your own forms, and records an audit trail. Combine it with the `admit` hook above.

```go
store, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db, ReadDB: readDB})
if err != nil {
	return err
}
accounts, err := account.New(account.Config{
	Store:  store,
	Origin: "https://reports.example.org", CookieName: "reports",
	Passwords: true, SessionLifetime: 12 * time.Hour,
	Roles: map[string][]string{
		"viewer": {"reports.read"},
		"admin":  {"reports.read", "reports.edit"},
	},
	OnEvent: func(ctx context.Context, e account.Event) {
		slog.InfoContext(ctx, "auth", "kind", e.Kind, "method", e.Method,
			"user", e.UserID, "reason", e.Reason)
	},
})
if err != nil {
	return err
}
web, err := accounthttp.New(accounthttp.Config{
	Accounts:     accounts,
	ReturnPrefix: "/", Fallback: "/reports", AfterLogout: "/signed-out",
	Render: func(w http.ResponseWriter, r *http.Request, p accounthttp.Page) {
		if p.Kind == accounthttp.PageError && p.Status == http.StatusUnauthorized {
			http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(p.Next), http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'nonce-"+p.Nonce+"'; frame-ancestors 'none'")
		w.WriteHeader(p.Status)
		_ = pages.ExecuteTemplate(w, "account.html", p)
	},
})
if err != nil {
	return err
}
```

The `account.html` template switches on `.Kind`. The login page posts the password form to `/auth/login` with the return path. It links the SSO start with the same path. `html/template` escapes both.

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

- **Pages.** `Render` receives every account page as an `accounthttp.Page`. The `accounthttp.PageKind` constants name each page: `PageLogin`, `PageLogout`, `PageChange`, `PageForgot`, `PageInvite`, `PageReset`, `PageSend`, and `PageError`. Write `p.Status`. A failed form comes back with its status and a generic `Message`. With `Render`, `GET /auth/login` is served even when `Passwords` is off, so an SSO-only app can use the same page. The `invite` and `reset` pages set `Link`. For them, copy the fragment script from `accounthttp.DefaultRender` and give it `p.Nonce`. To restyle one page only, call `accounthttp.DefaultRender(w, r, p)` for the other kinds.
- **Return path.** `/auth/login?next=` and the posted `next` field pass through `login.ReturnPath` with `ReturnPrefix` and `Fallback`. Absolute URLs, `//host` paths, backslashes, dot segments, encoded slashes, and control characters fall back. Give the OIDC provider the same `ReturnPrefix`.
- **Refusals.** `web.Require` and `web.RequireLogin` render `error` pages with 401, 403, or 503. `Next` holds the refused GET path, so the redirect above returns there after sign-in.
- **Your own handlers.** Wrap state-changing handlers that call `Authenticate` in `accounts.Protect` or `web.Protect`. Both run the same check. They require one exact `Origin` on unsafe methods and refuse a cross-site `Sec-Fetch-Site`.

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

- **Audit.** `OnEvent` receives an `account.Event`. It carries an `EventKind`, the method, the account, the time, and a `Reason` constant. The kinds are `EventLogin`, `EventLoginFailed`, `EventPasskeyAdded`, `EventPasskeyRenamed`, `EventPasskeyDeleted`, `EventLogout`, `EventCreated`, `EventInvited`, `EventPasswordSet`, `EventRoleChanged`, `EventRevoked`, `EventDisabled`, `EventEnabled`, and `EventDeleted`. The constants in [account/codes.go](../../account/codes.go) list every value. Events never carry passwords, cookies, tokens, link secrets, or email addresses. A failed password sign-in names the account only when the username matched one. The hook runs on the request goroutine after the change commits, so keep it fast.

## Continue with the recipes

1. [Configure SMTP, invite people, change and recover passwords](passwords.md).
2. [Protect a route, enforce object access, revoke sessions, and disable an account](access.md).
3. [Set up rate limits, monitoring, cleanup, tests, and a rollout](operations.md).
