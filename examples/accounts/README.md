# Try login, invitations and password recovery

Run from the `examples` module with Go 1.26 or later.

```sh
cd examples && go run ./accounts
```

The app listens at [localhost:8090](http://localhost:8090). It creates an in-memory SQLite database and prints the location of a private temporary directory. That directory is the mail inbox. Each message is a plain-text file. No SMTP account is needed.

1. Open the invitation file locally and follow the **entire** URL, including the fragment after `#`. The browser uses JavaScript to move the fragment into the form and clear the address bar.
2. Choose a test password of at least 15 characters. Sign in as `admin`. Select **View reports** to check the authenticated user and role.
3. Return home and select **Invite a member**. Enter `sam` and `sam@example.org`. Open the new invitation in a separate browser profile. Choose a password and sign in as `sam`.
4. Sam can view reports. **Invite a member** now returns 403. The invitation handler always assigns `member`.
5. Keep Sam signed in. Open [Forgot password](http://localhost:8090/auth/forgot) in the other profile, enter `sam@example.org` and follow the new reset link. Set a different password. The inbox receives a change notification.
6. Reload Sam's reports page. The old session returns 401. Sign in with the new password. Try **Change password** and **Sign out** as well.

Use synthetic data. Every message goes into the same local directory. Treat those files as sensitive. Ctrl+C shuts down the demo and removes its mailbox. After a crash, clean up the printed directory separately. Accounts disappear on restart.

## Try a passkey

Use the localhost URL above and a browser with WebAuthn JSON support. Within ten minutes of password sign-in, open [Passkeys](http://localhost:8090/passkeys), name a test credential, and select **Add passkey**. Approve the prompt on your device. Sign out from the home page and return to **Passkeys**. Select **Sign in with a passkey** to open reports without typing a username. Return to **Passkeys** to rename or remove the credential.

If enrollment asks you to sign in again, use **Password sign-in** or an existing passkey, then retry. The demo enables passkeys only on local accounts. Removing a key or restarting the demo removes the server record. Delete the test credential separately in your device's password manager.

## Optional OIDC

Register a public client with S256 PKCE and callback `http://localhost:8090/callback`. Set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_DOMAIN` before launching. The example admits a person whose verified email address is in `OIDC_DOMAIN`. Their first sign-in creates a member account named after the address's local part. Select **Use SSO** and check **View reports**.

The app starts with local accounts alone when `OIDC_ISSUER` is unset. Setting it enables real provider discovery. [The automated integration tests](../../account/flow_test.go) and [SQLite tests](../../store/sqlite/sqlite_test.go) use isolated fixtures instead.

Use the [cookbook](../../docs/cookbook) to switch to HTTPS, a persistent database and a real relay. Keep the local mailbox and automatic bootstrap confined to this demo.
