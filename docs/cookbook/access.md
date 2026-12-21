# Sessions and permissions

[Cookbook](README.md) · [Password lifecycle](passwords.md) · [Object-level access](../application-access.md)

## Protect a page

Use `web.RequireLogin` for a signed-in browser and `web.Require` for an exact, app-wide permission. `web` is the `*accounthttp.Web` from [the cookbook](README.md#mount-the-account-service). Both check the session and the account against the primary database. Both take an `http.Handler`, so you can wrap one route or a whole subrouter.

```go
mux.Handle("GET /profile", web.RequireLogin(profile))
create, err := web.Require("reports.edit", createReport)
if err != nil {
	return err
}
mux.Handle("POST /reports", create)
```

`Require` returns an error at registration when the handler is nil or no configured role grants the action. Without `Config.Roles`, every `Require` call fails, so use `RequireLogin` and your own checks.

Inside a protected handler, read the principal once. A role change takes effect on the next request.

```go
user, ok := account.Current(r)
if !ok {
	http.Error(w, "Sign in first", http.StatusUnauthorized)
	return
}
showEditButton := user.Can("reports.edit")
```

A missing account or an invalid session gets 401. A signed-in user without the grant gets 403. A database error gets 503. With `accounthttp.Config.Render`, these refusals render your `error` page, which can send a 401 to the login page with `Page.Next`. A zero `User` grants nothing. Each account has one global role. There is no admin bypass and no wildcard expansion. Grant `accounts.invite.viewer` only to roles that may create viewers. Keep account management methods behind their own application permissions.

## Enforce resource ownership

A global grant says whether the caller may edit reports at all. A workspace membership decides which reports they can edit. Load the report's workspace from storage and check the current membership with the authenticated user ID. Never take the role or the acting user ID from the submitted form.

For example, the following PostgreSQL statement checks membership and changes the report in one step. Run it behind `web.Require("reports.edit", ...)`. Bind the title, the report ID, and `user.ID` in that order. Require one affected row. For zero rows, return one response that does not tell a missing report from a denied one. Handle a database error separately.

```sql
UPDATE reports AS r
SET title = $1
WHERE r.id = $2
	AND EXISTS (
		SELECT 1 FROM workspace_members AS m
		WHERE m.workspace_id = r.workspace_id
			AND m.user_id = $3
			AND m.role IN ('editor', 'owner')
	);
```

Use the same membership condition for lists and for single reads. A mutation that must not race with revocation rechecks the account and the membership inside the write transaction, with suitable locks. A middleware snapshot can go stale during a request. See the [typed authorization example](../application-access.md) for token restrictions and domain checks.

## Understand the session

On a successful sign-in, the service creates a fresh 256-bit random cookie value and stores its SHA-256 digest. It also revokes the session that this browser presented before. With the built-in stores, both writes and the account read run in one transaction. With a separate `Config.Sessions` store, the new session is written after the account read and rechecked against the current account revision. The cookie is host-only, HttpOnly, SameSite=Lax, and `Path=/`, and it is Secure in production. A session expires after `Config.SessionLifetime`, eight hours by default, without sliding renewal. Other browsers can stay signed in.

For a custom route, `accounts.Authenticate(r)` reads the current user without middleware. It does not check CSRF. Wrap custom mutations in `accounts.Protect`, which applies the same origin check as the built-in handlers. A browser signs out with a same-origin POST to `/auth/logout`. `GET /auth/logout` renders a page with that form. Local logout leaves any upstream IdP session in place.

`User` carries `ID`, `Username`, `Email`, `Role`, and, for OIDC accounts, `Issuer`, `Subject`, and `Groups`. An OIDC account may have no email. `Groups` is the snapshot from the last sign-in through `AdmitOIDC`. Without `Config.Roles`, `Can` always returns false.

Session checks read from the primary by default. A single-writer SQLite pool can make them wait behind writes. In that case, set `ReadDB` in `sqlite.AccountsConfig`, or in `postgres.AccountsConfig` for synchronous PostgreSQL reads. `ReadDB` also serves `LookupID` and `List`. Never point it at an asynchronous replica, because a revoked session would stay valid until the replica catches up.

## Change access and revoke credentials

Resolve the account in an authorized administrative operation. A username is a lookup key. Store the returned stable ID in business records.

```go
id, err := accounts.LookupID(ctx, username)
if err != nil {
	return err
}
return accounts.Disable(ctx, id)
```

| Operation | Result |
| --- | --- |
| `SetRole(ctx, id, "viewer")` | Changes permissions for a claimed or OIDC account on its next request. An `Admission` with a role replaces it at the next OIDC sign-in. |
| `SetPassword(ctx, id, password)` | Replaces a local password and invalidates all sessions and links. |
| `RevokeAll(ctx, id)` | Invalidates every browser session of the account. Existing email links keep their expiry. |
| `Disable(ctx, id)` | Invalidates sessions and links and prevents login. Also cancels a pending invitation. |
| `Enable(ctx, id)` | Makes the account eligible again. Old links and sessions stay invalid. Send a pending user a new invitation. |
| `Delete(ctx, id)` | Removes the account and its sessions. Frees the username and email. Prefer `Disable` while your records still refer to the ID. |
| `List(ctx)` | Returns every account as an `account.Record`, without hashes or links, for administrative tools. |
| Password reset or change | Invalidates outstanding links and every earlier session, including the current one. |

Session invalidation increments a revision in the user row. A session with another revision is unusable even before cleanup. A change at the upstream IdP alone does not revoke existing local sessions. Connect deprovisioning to `Disable`. Keep your product's last-admin safeguards and any separate [CLI grant revocation](../cli.md) in the app. Feed your audit trail from `Config.OnEvent`. [accountcli](../../accountcli) exposes these operations as commands.
