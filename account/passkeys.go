package account

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	ceremonyTTL = 5 * time.Minute
	maxPasskeys = 20
)

// PasskeyConfig enables WebAuthn at the host of Config.Origin.
type PasskeyConfig struct {
	// DisplayName is the application name shown by authenticators. Required.
	DisplayName string
	// AllowOIDC explicitly permits passkeys on OIDC accounts. Passkey login
	// uses stored roles and groups without calling the provider or Admit.
	AllowOIDC bool
	// MaxEnrollmentSessionAge limits the time from sign-in to starting
	// registration. Zero defaults to ten minutes. Negative values are invalid.
	MaxEnrollmentSessionAge time.Duration
}

// Passkey is the public management view of a registered credential.
type Passkey struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type passkeyService struct {
	store                   PasskeyStore
	wa                      *webauthn.WebAuthn
	rpID                    string
	allowOIDC               bool
	maxEnrollmentSessionAge time.Duration
}

func newPasskeys(store Store, origin string, cfg PasskeyConfig) (*passkeyService, error) {
	st, ok := store.(PasskeyStore)
	if !ok {
		return nil, errors.New("account: passkeys require PasskeyStore")
	}
	if cfg.MaxEnrollmentSessionAge < 0 {
		return nil, errors.New("account: negative passkey enrollment session age")
	}
	if cfg.MaxEnrollmentSessionAge == 0 {
		cfg.MaxEnrollmentSessionAge = 10 * time.Minute
	}
	name := strings.TrimSpace(cfg.DisplayName)
	if !validDisplayText(name, 256) {
		return nil, errors.New("account: invalid passkey display name")
	}
	u, err := url.Parse(origin)
	if err != nil || net.ParseIP(u.Hostname()) != nil {
		return nil, errors.New("account: passkeys require a hostname")
	}
	timeout := webauthn.TimeoutConfig{Timeout: ceremonyTTL}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: name, RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification:   protocol.VerificationRequired,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil, errors.New("account: invalid passkey configuration")
	}
	return &passkeyService{
		store: st, wa: wa, rpID: u.Hostname(), allowOIDC: cfg.AllowOIDC,
		maxEnrollmentSessionAge: cfg.MaxEnrollmentSessionAge,
	}, nil
}

// PasskeysEnabled reports whether WebAuthn routes can be mounted.
func (s *Service) PasskeysEnabled() bool { return s.passkeys != nil }

type passkeyUser struct {
	id, name    string
	credentials webauthn.Credentials
}

func (u passkeyUser) WebAuthnID() []byte {
	h := sha256.Sum256([]byte(u.id))
	return h[:]
}
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func credentialID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func (k StoredPasskey) decode() (webauthn.Credential, error) {
	var c webauthn.Credential
	if json.Unmarshal([]byte(k.Credential), &c) != nil || credentialID(c.ID) != k.ID || len(c.PublicKey) == 0 {
		return c, ErrUnavailable
	}
	return c, nil
}

func (s *Service) passkeyTx(ctx context.Context, fn func(PasskeyTx) error) error {
	if !s.PasskeysEnabled() {
		return ErrDenied
	}
	return mapStoreError(s.store.Tx(ctx, func(tx AccountTx) error {
		p, ok := tx.(PasskeyTx)
		if !ok {
			return ErrUnavailable
		}
		return fn(p)
	}))
}

func (s *Service) passkeyEligible(u StoredUser) bool {
	if u.Disabled || !s.roleAllowed(u.Role) {
		return false
	}
	if u.Issuer != "" {
		return s.passkeys.allowOIDC && u.Subject != ""
	}
	return u.PasswordHash != ""
}

// Serialize management changes and recheck the authenticated revision after
// acquiring the account lock, including when sessions are stored separately.
func (s *Service) withPasskeys(r *http.Request, kind EventKind, fn func(PasskeyTx, StoredUser, []StoredPasskey) error) error {
	actor, err := s.Authenticate(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	err = s.passkeyTx(ctx, func(tx PasskeyTx) error {
		u, err := tx.Get(ctx, Lookup{ID: actor.ID})
		if err != nil {
			return err
		}
		if u.Revision != actor.revision || !s.passkeyEligible(u) {
			return ErrDenied
		}
		keys, err := tx.ListPasskeys(ctx, u.ID, s.passkeys.rpID)
		if err != nil {
			return err
		}
		return fn(tx, u, keys)
	})
	if err == nil && kind != "" {
		s.emit(ctx, Event{Kind: kind, UserID: actor.ID, Username: actor.Username})
	}
	return err
}

func passkeyList(keys []StoredPasskey) []Passkey {
	out := make([]Passkey, len(keys))
	for i, k := range keys {
		out[i] = Passkey{ID: k.ID, Name: k.Name}
	}
	return out
}

// ListPasskeys returns only the signed-in user's credentials for this RP.
func (s *Service) ListPasskeys(r *http.Request) ([]Passkey, error) {
	var out []Passkey
	err := s.withPasskeys(r, "", func(_ PasskeyTx, _ StoredUser, keys []StoredPasskey) error {
		out = passkeyList(keys)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RenamePasskey changes the signed-in user's label. Require CSRF protection.
func (s *Service) RenamePasskey(r *http.Request, id, name string) error {
	name = strings.TrimSpace(name)
	if !validDisplayText(name, 256) {
		return ErrDenied
	}
	return s.withPasskeys(r, EventPasskeyRenamed, func(tx PasskeyTx, _ StoredUser, keys []StoredPasskey) error {
		for _, k := range keys {
			if k.ID == id {
				k.Name = name
				return tx.UpdatePasskey(r.Context(), k)
			}
		}
		return ErrDenied
	})
}

// DeletePasskey removes a credential only if a login method remains.
// Require CSRF protection. Existing sessions remain valid.
func (s *Service) DeletePasskey(r *http.Request, id string) error {
	return s.withPasskeys(r, EventPasskeyDeleted, func(tx PasskeyTx, u StoredUser, keys []StoredPasskey) error {
		if len(keys) <= 1 && u.Issuer == "" && !s.passwords {
			return ErrDenied
		}
		return tx.DeletePasskey(r.Context(), u.ID, s.passkeys.rpID, id)
	})
}

// Bind registration to the original session as well as the browser cookie.
// Different purposes cannot consume each other's state.
func (s *Service) ceremonyDigest(r *http.Request, raw string, register bool) string {
	binding := "login"
	if register {
		binding = "register:" + s.cookieValue(r)
	}
	return digest(s.origin + "\x00" + binding + "\x00" + raw)
}

func (s *Service) saveCeremony(w http.ResponseWriter, r *http.Request, uid string, state *webauthn.SessionData) error {
	data, err := json.Marshal(state)
	if err != nil {
		return ErrUnavailable
	}
	raw := token()
	now := s.now()
	c := Ceremony{Digest: s.ceremonyDigest(r, raw, uid != ""), UserID: uid, State: string(data), Expires: now.Add(ceremonyTTL)}
	err = s.passkeyTx(r.Context(), func(tx PasskeyTx) error {
		if err := tx.PurgeCeremonies(r.Context(), now); err != nil {
			return err
		}
		if uid != "" {
			if _, err := tx.Get(r.Context(), Lookup{ID: uid}); err != nil {
				return err
			}
		}
		return tx.CreateCeremony(r.Context(), c)
	})
	if err == nil {
		http.SetCookie(w, &http.Cookie{Name: s.cookie + "-webauthn", Value: raw, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.secure, MaxAge: int(ceremonyTTL / time.Second)})
	}
	return err
}

func (s *Service) takeCeremony(r *http.Request, register bool) (Ceremony, webauthn.SessionData, error) {
	var c Ceremony
	var state webauthn.SessionData
	cookies := r.CookiesNamed(s.cookie + "-webauthn")
	if len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return c, state, ErrDenied
	}
	d := s.ceremonyDigest(r, cookies[0].Value, register)
	err := s.passkeyTx(r.Context(), func(tx PasskeyTx) error {
		var err error
		c, err = tx.TakeCeremony(r.Context(), d, s.now())
		return err
	})
	if err != nil {
		return c, state, err
	}
	if (c.UserID != "") != register || json.Unmarshal([]byte(c.State), &state) != nil || state.Challenge == "" || state.UserVerification != protocol.VerificationRequired {
		return c, state, ErrUnavailable
	}
	return c, state, nil
}

// BeginPasskeyRegistration creates options and sets a browser binding cookie.
// It returns ErrFreshSignInRequired if the current session is too old or
// predates passkey support. Custom handlers must enforce same-origin requests
// and rate limits throughout.
func (s *Service) BeginPasskeyRegistration(w http.ResponseWriter, r *http.Request) (*protocol.CredentialCreation, error) {
	var user passkeyUser
	err := s.withPasskeys(r, "", func(_ PasskeyTx, u StoredUser, keys []StoredPasskey) error {
		if !s.freshEnrollmentSession(r) {
			return ErrFreshSignInRequired
		}
		if len(keys) >= maxPasskeys {
			return ErrDenied
		}
		user = passkeyUser{id: u.ID, name: u.Username}
		for _, k := range keys {
			c, err := k.decode()
			if err != nil {
				return err
			}
			user.credentials = append(user.credentials, c)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	opts, state, err := s.passkeys.wa.BeginRegistration(user, webauthn.WithExclusions(user.credentials.CredentialDescriptors()))
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = s.saveCeremony(w, r, user.id, state); err != nil {
		return nil, err
	}
	return opts, nil
}

// FinishPasskeyRegistration consumes the ceremony and verifies the browser's
// credential JSON before enrolling it for the same authenticated session.
func (s *Service) FinishPasskeyRegistration(r *http.Request, name string, response []byte) error {
	c, state, err := s.takeCeremony(r, true)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if !validDisplayText(name, 256) {
		return ErrDenied
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return ErrDenied
	}
	key, err := s.passkeys.wa.CreateCredential(passkeyUser{id: c.UserID}, state, parsed)
	if err != nil || !bytes.Equal(key.ID, parsed.RawID) || len(key.ID) == 0 || len(key.ID) > 1023 {
		return ErrDenied
	}
	data, err := json.Marshal(key)
	if err != nil {
		return ErrUnavailable
	}
	return s.withPasskeys(r, EventPasskeyAdded, func(tx PasskeyTx, u StoredUser, keys []StoredPasskey) error {
		if c.UserID != u.ID || len(keys) >= maxPasskeys {
			return ErrDenied
		}
		return tx.CreatePasskey(r.Context(), StoredPasskey{ID: credentialID(key.ID), UserID: u.ID, RPID: s.passkeys.rpID, Name: name, Credential: string(data)})
	})
}

// BeginPasskeyLogin starts a usernameless login. Require CSRF and rate limits.
func (s *Service) BeginPasskeyLogin(w http.ResponseWriter, r *http.Request) (*protocol.CredentialAssertion, error) {
	if !s.PasskeysEnabled() {
		return nil, ErrDenied
	}
	opts, state, err := s.passkeys.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = s.saveCeremony(w, r, "", state); err != nil {
		return nil, err
	}
	return opts, nil
}

// FinishPasskeyLogin consumes the ceremony, verifies a discoverable assertion
// and rotates the session. Require same-origin requests and rate limits.
func (s *Service) FinishPasskeyLogin(w http.ResponseWriter, r *http.Request, response []byte) error {
	e := Event{Method: "passkey", Reason: ReasonCredentials}
	err := s.signInPasskey(w, r, response, &e)
	if err != nil {
		s.failed(r.Context(), e, err)
		if errors.Is(err, ErrDenied) {
			return refused(ReasonCredentials)
		}
	}
	return err
}

func (s *Service) signInPasskey(w http.ResponseWriter, r *http.Request, response []byte, e *Event) error {
	_, state, err := s.takeCeremony(r, false)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil || len(parsed.RawID) == 0 || len(parsed.RawID) > 1023 {
		return ErrDenied
	}
	ctx := r.Context()
	k, err := s.passkeys.store.GetPasskey(ctx, credentialID(parsed.RawID))
	if err != nil {
		return mapStoreError(err)
	}
	if k.RPID != s.passkeys.rpID {
		return ErrDenied
	}
	e.UserID = k.UserID
	stored, err := k.decode()
	if err != nil {
		return err
	}
	user := passkeyUser{id: k.UserID, credentials: webauthn.Credentials{stored}}
	lookup := func(id, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(id, stored.ID) || !bytes.Equal(handle, user.WebAuthnID()) {
			return nil, ErrDenied
		}
		return user, nil
	}
	_, key, err := s.passkeys.wa.ValidatePasskeyLogin(lookup, state, parsed)
	if err != nil {
		return ErrDenied
	}
	if key.Authenticator.CloneWarning {
		e.Reason = ReasonCloneWarning
		return ErrDenied
	}
	data, err := json.Marshal(key)
	if err != nil {
		return ErrUnavailable
	}
	return s.start(w, r, e, func(tx AccountTx) (StoredUser, EventKind, error) {
		p, ok := tx.(PasskeyTx)
		if !ok {
			return StoredUser{}, "", ErrUnavailable
		}
		u, err := tx.Get(ctx, Lookup{ID: k.UserID})
		if err != nil {
			return u, "", err
		}
		if !s.passkeyEligible(u) {
			return u, "", ErrDenied
		}
		// Recheck the exact credential under the owner lock. Neither revocation
		// nor another assertion may be overwritten by this verification result.
		keys, err := p.ListPasskeys(ctx, u.ID, k.RPID)
		if err != nil {
			return u, "", err
		}
		for _, current := range keys {
			if current.ID == k.ID && current.Credential == k.Credential {
				current.Credential = string(data)
				return u, "", p.UpdatePasskey(ctx, current)
			}
		}
		return u, "", ErrDenied
	})
}
