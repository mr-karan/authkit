package account

// PageKind names a page passed to Config.Render.
type PageKind string

// Page kinds. Render a generic page for any kind not listed here.
const (
	PageLogin  PageKind = "login"  // sign-in form, also served without Passwords when Render is set
	PageLogout PageKind = "logout" // sign-out form posting to /auth/logout
	PageChange PageKind = "change" // change of the signed-in user's password
	PageForgot PageKind = "forgot" // request for a reset link
	PageInvite PageKind = "invite" // first password from an invitation link
	PageReset  PageKind = "reset"  // new password from a reset link
	PageSend   PageKind = "send"   // invitation form served by InviteHandler
	PageError  PageKind = "error"  // request refused by Require or RequireLogin
)

// EventKind names what an Event reports.
type EventKind string

// Event kinds.
const (
	EventLogin       EventKind = "login"        // a session started
	EventLoginFailed EventKind = "login_failed" // a sign-in was refused; see Reason
	EventLogout      EventKind = "logout"       // a session was ended by its browser
	EventCreated     EventKind = "created"      // an account was added
	EventInvited     EventKind = "invited"      // an invitation was sent
	EventPasswordSet EventKind = "password_set" // a local password was set
	EventRoleChanged EventKind = "role_changed" // the role was set; Role holds it
	EventRevoked     EventKind = "revoked"      // every session of the account ended
	EventDisabled    EventKind = "disabled"     // the account was disabled
	EventEnabled     EventKind = "enabled"      // the account was enabled
	EventDeleted     EventKind = "deleted"      // the account was removed
)

// Reason qualifies an Event. Each value belongs to the kinds named below.
type Reason string

// Reasons.
const (
	// EventLoginFailed
	ReasonCredentials      Reason = "credentials"       // unknown username, wrong password or inactive account
	ReasonLimited          Reason = "limited"           // a rate limit refused the attempt
	ReasonUnavailable      Reason = "unavailable"       // storage or hashing capacity failed
	ReasonNotProvisioned   Reason = "not_provisioned"   // no account for the OIDC identity, and no Create
	ReasonDisabled         Reason = "disabled"          // the account is disabled
	ReasonChanged          Reason = "changed"           // the account was revoked, disabled, deleted or given a new password during sign-in
	ReasonUnknownRole      Reason = "unknown_role"      // the stored role is not in Config.Roles
	ReasonRefused          Reason = "refused"           // the Admit hook returned an error
	ReasonConflict         Reason = "conflict"          // the username or email belongs to another account
	ReasonInvalidAdmission Reason = "invalid_admission" // the Admission or identity failed validation

	// EventCreated
	ReasonLocal       Reason = "local"       // CreateLocal
	ReasonProvisioned Reason = "provisioned" // ProvisionOIDC
	ReasonOIDC        Reason = "oidc"        // first sign-in through AdmitOIDC

	// EventInvited and EventPasswordSet
	ReasonInvite Reason = "invite" // an invitation was sent or accepted

	// EventPasswordSet and EventRoleChanged
	ReasonAdmin Reason = "admin" // SetPassword or SetRole

	// EventPasswordSet
	ReasonChange Reason = "change" // ChangePassword
	ReasonReset  Reason = "reset"  // ResetPassword

	// EventRoleChanged
	ReasonSignIn Reason = "sign_in" // an Admission changed the role
)
