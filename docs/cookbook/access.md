# Sessions and permissions

[Cookbook](README.md) · [Password lifecycle](passwords.md) · [Object-level access](../application-access.md)

## Protect a page

Use `RequireLogin` for a signed-in browser and `Require` for an exact, app-wide permission. Both check the session and account against the primary database. These handlers accept an `http.Handler`, so you can register a single route or wrap a subrouter.

```go
mux.Handle("GET /profile", accounts.RequireLogin(profile))
mux.Handle("POST /reports", accounts.Require("reports.edit", createReport))
```

Inside a protected handler, read the principal once. A role change takes effect on the next request.

```go
user, ok := account.Current(r)
if !ok {
    http.Error(w, "Sign in first", http.StatusUnauthorized)
    return
}
showEditButton := user.Can("reports.edit")
```

A missing account or invalid session returns 401. An authenticated user without a grant gets 403. Database errors return 503. With `Config.Render`, these refusals render your `error` page, which can send a 401 to the login page with `Page.Next`. A zero user grants nothing. There is one global role per account, no special admin bypass and no wildcard expansion. Grant `accounts.invite.viewer` only to roles allowed to create viewers. Keep account management methods behind their own application permissions.

## Enforce resource ownership

A global grant answers whether the caller may edit reports at all. A workspace membership decides which reports they can edit. Load the report's workspace from storage and check current membership using the authenticated user ID. Never take either the role or acting user ID from the submitted form.

For example, the following PostgreSQL statement checks membership and changes the report together. Run it behind `Require("reports.edit", …)`. Bind the title, report ID and `user.ID` in order. Require one affected row. Return an indistinguishable missing-or-denied response for zero rows, and handle a database error separately.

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

Use the same membership condition for lists and individual reads. For mutations that must serialize with revocation, recheck the account and membership in the write transaction with appropriate locks. A middleware snapshot can become stale during a request. See the [typed authorization example](../application-access.md) for token restrictions and domain checks.

## Understand the session

On successful sign-in, the service creates a fresh 256-bit random cookie value and stores its SHA-256 digest. The same transaction revokes the session presented by that browser. The cookie is host-only, HttpOnly, SameSite=Lax, Path=/ and Secure in production. Sessions expire after `Config.SessionLifetime`, eight hours by default, without sliding renewal. Other browsers can remain signed in.

For a custom route, `accounts.Authenticate(r)` reads the current user without installing middleware. This call does not check CSRF. Wrap custom mutations in `accounts.Protect`, which applies the same origin check as the built-in handlers. A browser signs out with a same-origin POST to `/auth/logout`. `GET /auth/logout` renders a page with that form. Local logout leaves any upstream IdP session intact.

`User` carries `ID`, `Username`, `Email`, `Role` and, for OIDC accounts, `Issuer`, `Subject` and `Groups`. An OIDC account may have no email. `Groups` is the snapshot from the last sign-in through `AdmitOIDC`.

Session checks read from the primary by default. If a single-writer SQLite pool would make them wait behind writes, pass `sqlite.WithReadDB(readDB)` to `sqlite.NewAccounts` (or `postgres.WithReadDB(readDB)` for synchronous PostgreSQL reads). It also serves `LookupID` and `List`. Never point it at an asynchronous replica: a revoked session would stay valid until the replica catches up.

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
| `RevokeAll(ctx, id)` | Invalidates all browser sessions for this account. Existing email links keep their current expiry. |
| `Disable(ctx, id)` | Invalidates sessions and links and prevents login. Also cancels a pending invitation. |
| `Enable(ctx, id)` | Restores access eligibility. Old links and sessions stay invalid. Reissue a pending invitation explicitly. |
| `Delete(ctx, id)` | Removes the account and its sessions. Frees the username and email. Prefer `Disable` while your records still refer to the ID. |
| `List(ctx)` | Returns every account as an `account.Record`, without hashes or links, for administrative tools. |
| Password reset or change | Invalidates outstanding links and every previous session, including the current one. |

Session invalidation increments a revision in the user row. A session with a different revision is unusable even before cleanup. Updating an upstream IdP alone does not revoke existing local sessions. Connect deprovisioning to `Disable`. Keep your product's last-admin safeguards and any separate [CLI grant revocation](../cli.md) in the app. Feed your audit trail from `Config.OnEvent`. [accountcli](../../accountcli) exposes these operations as commands.
