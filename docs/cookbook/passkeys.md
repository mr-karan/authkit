# Sign in with a passkey

Start with the [account service](README.md#mount-the-account-service). Apply [account migration 3](operations.md#apply-migrations) before upgrading. To let signed-in local users add passkeys, set this field before calling `account.New`.

```go
cfg.Passkeys = &account.PasskeyConfig{DisplayName: "Reports"}
accounts, err := account.New(cfg)
if err != nil {
    return err
}
```

A nil `Passkeys` disables the routes. Supply a nonblank application name of up to 256 bytes without control characters and a [passkey store](../storage.md#passkeys-and-ceremonies). Invalid configuration fails at startup. The relying party ID is the hostname of `Config.Origin`. IP literals are rejected. Use HTTPS in production and `http://localhost:8090` with `Development: true` for the [demo](../../examples/accounts). Keep the hostname stable. Credentials registered on one host cannot move to another.

Start registration within ten minutes of signing in. Set `PasskeyConfig.MaxEnrollmentSessionAge` to a positive duration to change this window. Zero selects the default and negative values fail at startup. An older session, or one issued before enabling passkeys, can still manage existing keys. When `BeginPasskeyRegistration` returns `account.ErrFreshSignInRequired` (also matching `account.ErrDenied`), ask the user to sign in again and restart registration. The HTTP handler returns 401 with “Sign in again to add a passkey”.

Keep `Passwords` on for enrollment and recovery. Turning it off blocks password sign-in and recovery. Either login option enables local sessions, so changing methods alone leaves live sessions intact. Use `RevokeAll` to invalidate them. Pending invitations cannot enroll. A password change or reset invalidates sessions but leaves passkeys registered. Review registered keys separately after recovering an account.

**OIDC accounts are excluded by default.** Set `PasskeyConfig.AllowOIDC` only if local sign-in is an acceptable alternative to SSO. A passkey authenticates against the stored identity, role and group snapshot. It skips the provider and the admission hook. Connect deprovisioning to `Disable` and leave this option off if each sign-in needs fresh claims or provider policy checks.

## Administrator recovery

Authorize the operator in your application before calling these methods. They work for disabled accounts and apply only to the configured relying party. Never expose them as self-service endpoints.

```go
keys, err := accounts.AdminListPasskeys(ctx, userID)
if err != nil {
    return err
}
lostKeyID, confirmed := chooseLostKey(keys) // application prompt
if !confirmed {
    return nil
}
return accounts.AdminDeletePasskey(ctx, userID, lostKeyID)
```

An empty ID, a missing credential or a credential outside this account and relying party returns `account.ErrDenied`. Use credential IDs for selection because labels can repeat.

For suspected compromise, [disable the account and remove all its passkeys](../../account/example_test.go) with `accounts.Disable(ctx, userID)` followed by `accounts.AdminDeleteAllPasskeys(ctx, userID)`. Leave the account disabled if removal fails. Verify ownership and arrange an alternate login before restoring access.

Administrative removal can delete the last login method and leaves existing sessions valid on its own. Use `RevokeAll` to end sessions without disabling the account. A successful removal emits one `EventPasskeyDeleted` with `ReasonAdmin`. Removing all keys from an empty list succeeds without an event.

## Browser calls

`web.Routes()` includes all endpoints. For separate routing, use [web.PasskeyHandler](../../accounthttp/example_test.go) and mount both the collection and its subtree. The default prefix below follows `Config.BasePath`. Send JSON with no query string on each mutation. Every route uses the client rate limit. Custom handlers calling service methods directly must apply `accounts.Protect`, rate limits and request size limits themselves.

| Method and path | Request | Success |
| --- | --- | --- |
| POST /auth/passkeys/register/begin | `{}` with a recent session | 200 with creation options |
| POST /auth/passkeys/register/finish | `{name, credential}` with the same session | 204 |
| POST /auth/passkeys/login/begin | `{}` | 200 with discoverable request options |
| POST /auth/passkeys/login/finish | `{credential}` | 204 with a fresh session cookie |
| GET /auth/passkeys | Current session | 200 with an array of `{id, name}` |
| PATCH /auth/passkeys | `{id, name}` with a session | 204 |
| DELETE /auth/passkeys | `{id}` with a session | 204 |

Here is a sign-in button handler for a browser with WebAuthn JSON support. Check both responses before opening protected content.

```js
async function signIn() {
  async function post(step, body) {
    const res = await fetch("/auth/passkeys/login/" + step, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error("Sign-in failed. Start again.");
    return res;
  }
  const options = await (await post("begin", {})).json();
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
  const credential = await navigator.credentials.get({publicKey});
  await post("finish", {credential: credential.toJSON()});
  location.assign("/reports");
}
```

For registration, call `parseCreationOptionsFromJSON` and `navigator.credentials.create` as in the [complete example](../../examples/accounts/passkeys.html). Send a trimmed, nonempty label of at most 256 bytes without control characters. A user can have up to 20 passkeys per host. Removing a passkey requires another key, an enabled local password or an OIDC identity. Removal leaves existing sessions and the device's copy intact.

## Handle failure

The latest start sets a five-minute HttpOnly binding cookie. Finish in the same browser and avoid competing tabs. Verification requires user verification on the device and a matching credential owner. A matching ceremony is consumed before verification, even on failure. Restart after cancellation or refusal. A non-advancing signature counter denies login and records `ReasonCloneWarning` with the credential owner's `UserID`. Authenticators that consistently report zero can still sign in.

The endpoints return 400 for malformed request envelopes or bodies over 128 KiB, 401 for refused operations, 403 for rejected origins, 409 for duplicate credentials, 429 with `Retry-After` for throttling, and 503 on operational failures. Keep cookies, response bodies and WebAuthn data out of logs. Audit `EventPasskeyAdded`, `EventPasskeyRenamed`, `EventPasskeyDeleted` and login outcomes with method `passkey`.
