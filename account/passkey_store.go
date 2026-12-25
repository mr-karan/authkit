package account

import (
	"context"
	"time"
)

// StoredPasskey holds a globally unique base64url credential ID and the
// complete WebAuthn credential JSON, including the signature counter and flags.
// Keep this record out of responses and logs.
type StoredPasskey struct {
	ID, UserID, RPID, Name, Credential string
}

// MaxPendingCeremonies is the shared store limit for pending registrations
// and logins across all accounts.
const MaxPendingCeremonies = 4096

// Ceremony holds opaque server-side WebAuthn state keyed by the digest of
// a random browser cookie. UserID is empty only for discoverable login.
type Ceremony struct {
	Digest, UserID, State string
	Expires               time.Time
}

// PasskeyStore optionally extends Store. Its Tx must supply a PasskeyTx.
// GetPasskey returns a snapshot or ErrNotFound. Deleting a user must also
// delete their credentials and registration ceremonies.
type PasskeyStore interface {
	Store
	GetPasskey(ctx context.Context, id string) (StoredPasskey, error)
}

// PasskeyTx extends AccountTx. Lock the owner with Get before reading or
// writing credentials. ListPasskeys orders by ID. Create rejects duplicate
// IDs with ErrConflict. Updates and deletes require matching owner and RP.
// The service calls PurgeCeremonies before CreateCeremony. Serialize the
// capacity check and insert, returning ErrUnavailable at MaxPendingCeremonies.
// TakeCeremony atomically removes and returns one unexpired record or
// returns ErrNotFound. Commit the take before attempting verification.
type PasskeyTx interface {
	AccountTx
	ListPasskeys(ctx context.Context, userID, rpID string) ([]StoredPasskey, error)
	CreatePasskey(ctx context.Context, key StoredPasskey) error
	UpdatePasskey(ctx context.Context, key StoredPasskey) error
	DeletePasskey(ctx context.Context, userID, rpID, id string) error
	CreateCeremony(ctx context.Context, c Ceremony) error
	TakeCeremony(ctx context.Context, digest string, now time.Time) (Ceremony, error)
	PurgeCeremonies(ctx context.Context, now time.Time) error
}
