# A complete sign-in and logout

[main.go](main.go) connects the two authkit routes to an [SCS](https://github.com/alexedwards/scs) session. It admits one verified email, rotates the session token at login, protects `/account` and destroys the session on a cross-origin-protected POST to `/logout`.

## Run without a provider account

Run the [browser test](main_test.go) from the `examples` module. It starts a temporary TLS issuer and follows the browser flow with a cookie jar.

```sh
cd examples && go test -v -run TestBrowserSignIn ./web
```

## Use your own provider

Register an OpenID Connect client with the exact redirect URI `http://127.0.0.1:8080/callback`. Enable authorization code with S256 PKCE and request access to email. The provider must supply a verified address in the ID token or UserInfo.

Replace these sample values and run from the `examples` module.

```sh
export OIDC_ISSUER=https://id.example.org
export OIDC_CLIENT_ID=local-demo
export ALLOWED_EMAIL=alice@example.org
cd examples && go run ./web
```

Open [the local app](http://127.0.0.1:8080/) using the same host as the callback. Choose **Sign in**, then **Sign out**. The demo compares the full email address exactly. A different address receives a 403.

The example defaults to a public client. For a confidential registration that requires `client_secret_basic`, provide `OIDC_CLIENT_SECRET` through your secret manager. Avoid pasting secrets into shell history.

## Before adapting this example

The demo binds only to loopback. It explicitly enables development HTTP, uses in-memory stores and has no login rate limiter. It has no persistent account linking. For a deployed app, use HTTPS, secure session cookies, issuer and subject as the account key, and the [deployment checklist](../../docs/integration.md#deployment-checklist).
