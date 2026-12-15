# Signing in from a CLI

A desktop CLI can open your existing sign-in page. To give the CLI scoped API access, your application also needs an OAuth authorization server. It can be a separate service or a component of the app.

**Authkit handles one step in this design.** When the browser reaches your app without an authenticated session, use the normal [browser login](integration.md) before showing consent. If the session already exists, the CLI flow can skip authkit entirely.

## Two round trips

| | Browser sign-in | CLI authorization |
| --- | --- | --- |
| Client | Your Go web app using authkit | Native CLI, a public client |
| Server | Your upstream identity provider | Your application's OAuth server |
| Callback | Fixed HTTPS route in your Go app | Temporary loopback listener owned by the CLI |
| Result | Verified identity for the app to admit | Access token for a specific API and approved scopes |
| State and PKCE | Created and checked by authkit for the browser login | Created and checked independently by the CLI and OAuth server |

For example, a CLI requesting `reports.read` can use this sequence.

1. The CLI creates fresh state and an S256 PKCE challenge, opens a loopback listener, and sends the system browser to the OAuth server's authorization endpoint. Follow [OAuth for Native Apps](https://www.rfc-editor.org/rfc/rfc8252.html).
2. The OAuth server validates the registered client, redirect, resource and requested scopes. It stores the request under a short-lived opaque reference bound to the browser.
3. If login is needed, the server starts authkit with a local destination such as `/consent/pending/abc`. Configure `ReturnPrefix` accordingly. **Never pass the CLI redirect URI as `next`.** Preserve the pending request binding across session rotation.
4. The app admits the subject and creates a session. The consent handler recovers the pending request, rechecks the session and displays the client and requested access. Protect the decision against CSRF. Denial must issue no grant.
5. The OAuth server returns its own short-lived authorization code and the CLI's state to the registered loopback address. The CLI verifies state, exchanges the code with its verifier and closes the listener. Keep tokens out of browser URLs.
6. The API validates the token for its [intended resource](https://www.rfc-editor.org/rfc/rfc8707.html) and intersects scopes with the account's current permissions. A read grant cannot edit a report. An API token for one resource cannot be reused at a different service.

## Where to put the code

Keep client registration, consent, issuance, refresh, revocation and time-limited write approvals in the OAuth server. Follow the [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html) for refresh token protection. Keep local credential storage, refresh coordination and logout in the native client. The client can be written in any language.

Authkit exposes neither the upstream ID token nor the upstream access token. It has no bearer middleware, device authorization endpoint or native SDK. The API still needs [application authorization](application-access.md).

## Integration tests worth keeping

- An existing session reaches consent without an upstream round trip.
- A signed-out user returns to the original request after login. A second browser cannot resume that request.
- Denied consent, mismatched CLI state, wrong PKCE verifier or a spent code produces no usable CLI session.
- Revoking a grant, removing a membership or expiring a temporary write approval takes effect according to the application's documented access policy.
