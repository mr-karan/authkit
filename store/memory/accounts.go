// Package memory provides zero-dependency in-memory stores for authkit.
// They are safe for concurrent use, start no goroutines, and lose state on
// process restart.
package memory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mr-karan/authkit/account"
)

type memUser struct {
	user       account.StoredUser
	linkDigest string
	linkKind   account.LinkKind
	linkUntil  time.Time
	resetAfter time.Time
}

func cloneUser(u account.StoredUser) account.StoredUser {
	if len(u.Groups) == 0 {
		u.Groups = nil
	} else {
		u.Groups = slices.Clone(u.Groups)
	}
	return u
}

// Accounts implements account.Store, account.SessionStore, account.LinkStore,
// account.SessionAuthenticator, and account.SessionStarter in memory.
type Accounts struct {
	mu       sync.Mutex
	users    map[string]*memUser
	sessions map[string]account.Session
}

// NewAccounts creates an empty in-memory account store.
func NewAccounts() *Accounts {
	return &Accounts{
		users:    make(map[string]*memUser),
		sessions: make(map[string]account.Session),
	}
}

var (
	_ account.Store              = (*Accounts)(nil)
	_ account.SessionStore       = (*Accounts)(nil)
	_ account.LinkStore          = (*Accounts)(nil)
	_ account.AtomicSessionStore = (*Accounts)(nil)
)

func (a *Accounts) conflictLocked(u account.StoredUser, excludeID string) bool {
	for id, mu := range a.users {
		if id == excludeID {
			continue
		}
		if mu.user.ID == u.ID || mu.user.Username == u.Username {
			return true
		}
		if u.Email != "" && mu.user.Email == u.Email {
			return true
		}
		if u.Issuer != "" && u.Subject != "" && mu.user.Issuer == u.Issuer && mu.user.Subject == u.Subject {
			return true
		}
	}
	return false
}

func (a *Accounts) digestTakenLocked(digest, excludeID string) bool {
	if digest == "" {
		return false
	}
	for id, mu := range a.users {
		if id != excludeID && mu.linkDigest == digest {
			return true
		}
	}
	return false
}

func (a *Accounts) Create(ctx context.Context, u account.StoredUser) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if u.ID == "" || u.Username == "" || u.Role == "" || ((u.Issuer == "") != (u.Subject == "")) {
		return errors.New("memory: invalid account")
	}
	if u.Issuer != "" && u.PasswordHash != "" {
		return errors.New("memory: oidc account cannot have password")
	}
	if u.Issuer == "" && u.Email == "" {
		return errors.New("memory: local account requires email")
	}
	if u.Issuer == "" && len(u.Groups) > 0 {
		return errors.New("memory: local account cannot have groups")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conflictLocked(u, "") {
		return account.ErrConflict
	}
	if u.Revision == 0 {
		u.Revision = 1
	}
	a.users[u.ID] = &memUser{user: cloneUser(u)}
	return nil
}

func (a *Accounts) GetByID(ctx context.Context, id string) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok {
		return account.StoredUser{}, account.ErrNotFound
	}
	return cloneUser(mu.user), nil
}

func (a *Accounts) GetByUsername(ctx context.Context, username string) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, mu := range a.users {
		if mu.user.Username == username {
			return cloneUser(mu.user), nil
		}
	}
	return account.StoredUser{}, account.ErrNotFound
}

func (a *Accounts) GetByOIDC(ctx context.Context, issuer, subject string) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, mu := range a.users {
		if mu.user.Issuer == issuer && mu.user.Subject == subject {
			return cloneUser(mu.user), nil
		}
	}
	return account.StoredUser{}, account.ErrNotFound
}

func (a *Accounts) List(ctx context.Context) ([]account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]account.StoredUser, 0, len(a.users))
	for _, mu := range a.users {
		out = append(out, cloneUser(mu.user))
	}
	slices.SortFunc(out, func(x, y account.StoredUser) int {
		return strings.Compare(x.Username, y.Username)
	})
	return out, nil
}

func (a *Accounts) UpdateOIDC(ctx context.Context, id string, upd account.OIDCUpdate) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok || mu.user.Issuer == "" || mu.user.Disabled {
		return 0, account.ErrNotFound
	}
	if upd.SetEmail && upd.Email != "" {
		for oid, other := range a.users {
			if oid != id && other.user.Email == upd.Email {
				return 0, account.ErrConflict
			}
		}
	}
	if upd.SetEmail {
		mu.user.Email = upd.Email
	}
	if upd.Role != "" {
		mu.user.Role = upd.Role
	}
	if len(upd.Groups) == 0 {
		mu.user.Groups = nil
	} else {
		mu.user.Groups = slices.Clone(upd.Groups)
	}
	return mu.user.Revision, nil
}

func (a *Accounts) SetRole(ctx context.Context, id, role string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok || (mu.user.PasswordHash == "" && mu.user.Issuer == "") {
		return "", account.ErrNotFound
	}
	mu.user.Role = role
	return mu.user.Username, nil
}

func (a *Accounts) SetDisabled(ctx context.Context, id string, disabled bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok {
		return "", account.ErrNotFound
	}
	if disabled {
		mu.user.Disabled = true
		mu.user.Revision++
		mu.linkDigest, mu.linkKind, mu.linkUntil = "", "", time.Time{}
		return mu.user.Username, nil
	}
	if !mu.user.Disabled {
		return "", account.ErrNotFound
	}
	mu.user.Disabled = false
	return mu.user.Username, nil
}

func (a *Accounts) BumpRevision(ctx context.Context, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok {
		return "", account.ErrNotFound
	}
	mu.user.Revision++
	return mu.user.Username, nil
}

func (a *Accounts) SetPassword(ctx context.Context, id, hash string, expectRevision int64) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok || mu.user.Issuer != "" {
		return "", "", account.ErrNotFound
	}
	if expectRevision > 0 && (mu.user.Disabled || mu.user.Revision != expectRevision) {
		return "", "", account.ErrNotFound
	}
	mu.user.PasswordHash = hash
	mu.user.Revision++
	mu.linkDigest, mu.linkKind, mu.linkUntil = "", "", time.Time{}
	return mu.user.Username, mu.user.Email, nil
}

func (a *Accounts) Delete(ctx context.Context, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[id]
	if !ok {
		return "", account.ErrNotFound
	}
	username := mu.user.Username
	delete(a.users, id)
	for d, s := range a.sessions {
		if s.UserID == id {
			delete(a.sessions, d)
		}
	}
	return username, nil
}

func (a *Accounts) CreateSession(ctx context.Context, s account.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.sessions[s.Digest]; exists {
		return account.ErrConflict
	}
	a.sessions[s.Digest] = s
	return nil
}

func (a *Accounts) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
	if err := ctx.Err(); err != nil {
		return account.Session{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[digest]
	if !ok || !s.Expires.After(now) {
		return account.Session{}, account.ErrNotFound
	}
	return s, nil
}

func (a *Accounts) DeleteSession(ctx context.Context, digest string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[digest]
	if !ok {
		return "", account.ErrNotFound
	}
	delete(a.sessions, digest)
	return s.UserID, nil
}

func (a *Accounts) DeleteUserSessions(ctx context.Context, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for d, s := range a.sessions {
		if s.UserID == userID {
			delete(a.sessions, d)
		}
	}
	return nil
}

func (a *Accounts) PurgeSessions(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for d, s := range a.sessions {
		if !s.Expires.After(now) {
			delete(a.sessions, d)
		}
	}
	return nil
}

func (a *Accounts) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for d, s := range a.sessions {
		mu, ok := a.users[s.UserID]
		if !s.Expires.After(now) || !ok || mu.user.Revision != s.Revision {
			delete(a.sessions, d)
		}
	}
	return nil
}

func (a *Accounts) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[digest]
	if !ok || !s.Expires.After(now) {
		return account.StoredUser{}, account.ErrNotFound
	}
	mu, ok := a.users[s.UserID]
	if !ok || mu.user.Disabled || mu.user.Revision != s.Revision {
		return account.StoredUser{}, account.ErrNotFound
	}
	return cloneUser(mu.user), nil
}

func (a *Accounts) StartSession(ctx context.Context, s account.Session, replaceDigest string) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[s.UserID]
	if !ok || mu.user.Disabled || mu.user.Revision != s.Revision {
		return account.StoredUser{}, account.ErrNotFound
	}
	if _, exists := a.sessions[s.Digest]; exists {
		return account.StoredUser{}, account.ErrConflict
	}
	a.sessions[s.Digest] = s
	if replaceDigest != "" && replaceDigest != s.Digest {
		delete(a.sessions, replaceDigest)
	}
	return cloneUser(mu.user), nil
}

func (a *Accounts) UpsertInvite(ctx context.Context, u account.StoredUser, digest string, expires time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if u.ID == "" || u.Username == "" || u.Email == "" || u.Role == "" || digest == "" {
		return "", errors.New("memory: invalid invite")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, existing := range a.users {
		if existing.user.Email == u.Email {
			if existing.user.Username == u.Username && existing.user.Role == u.Role &&
				!existing.user.Disabled && existing.user.PasswordHash == "" && existing.user.Issuer == "" {
				if a.digestTakenLocked(digest, existing.user.ID) {
					return "", account.ErrConflict
				}
				existing.linkDigest = digest
				existing.linkKind = account.LinkInvite
				existing.linkUntil = expires
				return existing.user.ID, nil
			}
			return "", account.ErrConflict
		}
	}
	if a.conflictLocked(u, "") || a.digestTakenLocked(digest, "") {
		return "", account.ErrConflict
	}
	a.users[u.ID] = &memUser{
		user: account.StoredUser{
			ID:       u.ID,
			Username: u.Username,
			Email:    u.Email,
			Role:     u.Role,
			Revision: 1,
		},
		linkDigest: digest,
		linkKind:   account.LinkInvite,
		linkUntil:  expires,
	}
	return u.ID, nil
}

func (a *Accounts) IssueReset(ctx context.Context, email, digest string, expires, nextAllowed, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, mu := range a.users {
		if mu.user.Email != email {
			continue
		}
		if mu.user.Disabled || mu.user.Issuer != "" || mu.user.PasswordHash == "" || mu.resetAfter.After(now) {
			return "", account.ErrNotFound
		}
		if a.digestTakenLocked(digest, mu.user.ID) {
			return "", account.ErrConflict
		}
		mu.linkDigest = digest
		mu.linkKind = account.LinkReset
		mu.linkUntil = expires
		mu.resetAfter = nextAllowed
		return mu.user.Username, nil
	}
	return "", account.ErrNotFound
}

func (a *Accounts) FindLink(ctx context.Context, digest string, kind account.LinkKind, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, mu := range a.users {
		if mu.linkDigest == digest && mu.linkKind == kind && mu.linkUntil.After(now) && !mu.user.Disabled {
			return mu.user.ID, nil
		}
	}
	return "", account.ErrNotFound
}

func (a *Accounts) RedeemLink(ctx context.Context, userID, digest string, kind account.LinkKind, passwordHash string, now time.Time) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[userID]
	if !ok || mu.user.Disabled || mu.user.Issuer != "" ||
		mu.linkDigest != digest || mu.linkKind != kind || !mu.linkUntil.After(now) {
		return "", "", account.ErrNotFound
	}
	if (kind == account.LinkInvite && mu.user.PasswordHash != "") ||
		(kind == account.LinkReset && mu.user.PasswordHash == "") {
		return "", "", account.ErrNotFound
	}
	mu.user.PasswordHash = passwordHash
	mu.user.Revision++
	mu.linkDigest, mu.linkKind, mu.linkUntil = "", "", time.Time{}
	return mu.user.Username, mu.user.Email, nil
}

func (a *Accounts) ClearLink(ctx context.Context, digest string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, mu := range a.users {
		if mu.linkDigest == digest {
			mu.linkDigest, mu.linkKind, mu.linkUntil = "", "", time.Time{}
		}
	}
	return nil
}

func (a *Accounts) PurgeLinks(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, mu := range a.users {
		if mu.linkDigest != "" && !mu.linkUntil.After(now) {
			mu.linkDigest, mu.linkKind, mu.linkUntil = "", "", time.Time{}
		}
	}
	return nil
}
