package account

// EventKind names what an Event reports.
type EventKind string

// Event kinds.
const (
	EventLogin          EventKind = "login"           // a session started
	EventLoginFailed    EventKind = "login_failed"    // a sign-in was refused; see Reason
	EventLogout         EventKind = "logout"          // a session was ended by its browser
	EventCreated        EventKind = "created"         // an account was added
	EventInvited        EventKind = "invited"         // an invitation was sent
	EventPasswordSet    EventKind = "password_set"    // a local password was set
	EventPasskeyAdded   EventKind = "passkey_added"   // a passkey was registered
	EventPasskeyRenamed EventKind = "passkey_renamed" // a passkey label changed
	EventPasskeyDeleted EventKind = "passkey_deleted" // one or more passkeys were removed
	EventRoleChanged    EventKind = "role_changed"    // the role was set; Role holds it
	EventRevoked        EventKind = "revoked"         // every session of the account ended
	EventDisabled       EventKind = "disabled"        // the account was disabled
	EventEnabled        EventKind = "enabled"         // the account was enabled
	EventDeleted        EventKind = "deleted"         // the account was removed
)

// Reason qualifies an Event. Each value belongs to the kinds named below.
type Reason string

// Reasons.
const (
	// EventLoginFailed
	ReasonCloneWarning     Reason = "clone_warning"     // passkey counter failed to advance
	ReasonCredentials      Reason = "credentials"       // unknown username, wrong password or inactive account
	ReasonLimited          Reason = "limited"           // a rate limit refused the attempt
	ReasonUnavailable      Reason = "unavailable"       // storage, hashing, or request context failed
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

	// EventPasswordSet, EventPasskeyDeleted and EventRoleChanged
	ReasonAdmin Reason = "admin" // an administrator made the change

	// EventPasswordSet
	ReasonChange Reason = "change" // ChangePassword
	ReasonReset  Reason = "reset"  // ResetPassword

	// EventRoleChanged
	ReasonSignIn Reason = "sign_in" // an Admission changed the role
)
