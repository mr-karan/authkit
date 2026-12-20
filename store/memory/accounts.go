// Package memory provides zero-dependency in-memory stores for authkit.
// They are safe for concurrent use, start no goroutines, and lose state on
// process restart.
package memory

import (
	"cmp"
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

func (u *memUser) clearLink() {
	u.linkDigest, u.linkKind, u.linkUntil = "", "", time.Time{}
}

func cloneGroups(groups []string) []string {
	if len(groups) == 0 {
		return nil
	}
	return slices.Clone(groups)
}

func cloneUser(u account.StoredUser) account.StoredUser {
	u.Groups = cloneGroups(u.Groups)
	return u
}

// Accounts implements account.Store, account.SessionStore, account.LinkStore,
// and account.AtomicSessionStore in memory.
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

func (a *Accounts) findUserLocked(match func(*memUser) bool) *memUser {
	for _, mu := range a.users {
		if match(mu) {
			return mu
		}
	}
	return nil
}

func (a *Accounts) conflictLocked(u account.StoredUser, excludeID string) bool {
	return a.findUserLocked(func(mu *memUser) bool {
		if mu.user.ID == excludeID {
			return false
		}
		return mu.user.ID == u.ID || mu.user.Username == u.Username ||
			(u.Email != "" && mu.user.Email == u.Email) ||
			(u.Issuer != "" && u.Subject != "" && mu.user.Issuer == u.Issuer && mu.user.Subject == u.Subject)
	}) != nil
}

func (a *Accounts) digestTakenLocked(digest, excludeID string) bool {
	if digest == "" {
		return false
	}
	return a.findUserLocked(func(mu *memUser) bool {
		return mu.user.ID != excludeID && mu.linkDigest == digest
	}) != nil
}

func (a *Accounts) deleteUserSessionsLocked(userID string) {
	for d, s := range a.sessions {
		if s.UserID == userID {
			delete(a.sessions, d)
		}
	}
}

func (a *Accounts) Create(ctx context.Context, u account.StoredUser) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch {
	case u.ID == "" || u.Username == "" || u.Role == "" || ((u.Issuer == "") != (u.Subject == "")):
		return errors.New("memory: invalid account")
	case u.Issuer != "" && u.PasswordHash != "":
		return errors.New("memory: oidc account cannot have password")
	case u.Issuer == "" && u.Email == "":
		return errors.New("memory: local account requires email")
	case u.Issuer == "" && len(u.Groups) > 0:
		return errors.New("memory: local account cannot have groups")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conflictLocked(u, "") {
		return account.ErrConflict
	}
	u.Revision = cmp.Or(u.Revision, int64(1))
	a.users[u.ID] = &memUser{user: cloneUser(u)}
	return nil
}

func (a *Accounts) getMatching(ctx context.Context, match func(*memUser) bool) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if mu := a.findUserLocked(match); mu != nil {
		return cloneUser(mu.user), nil
	}
	return account.StoredUser{}, account.ErrNotFound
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
	return a.getMatching(ctx, func(mu *memUser) bool { return mu.user.Username == username })
}

func (a *Accounts) GetByOIDC(ctx context.Context, issuer, subject string) (account.StoredUser, error) {
	return a.getMatching(ctx, func(mu *memUser) bool { return mu.user.Issuer == issuer && mu.user.Subject == subject })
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
	if upd.SetEmail && upd.Email != "" && a.findUserLocked(func(other *memUser) bool {
		return other.user.ID != id && other.user.Email == upd.Email
	}) != nil {
		return 0, account.ErrConflict
	}
	if upd.SetEmail {
		mu.user.Email = upd.Email
	}
	if upd.Role != "" {
		mu.user.Role = upd.Role
	}
	mu.user.Groups = cloneGroups(upd.Groups)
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
	if !ok || (!disabled && !mu.user.Disabled) {
		return "", account.ErrNotFound
	}
	mu.user.Disabled = disabled
	if disabled {
		mu.user.Revision++
		mu.clearLink()
	}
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
	if !ok || mu.user.Issuer != "" || (expectRevision > 0 && (mu.user.Disabled || mu.user.Revision != expectRevision)) {
		return "", "", account.ErrNotFound
	}
	mu.user.PasswordHash = hash
	mu.user.Revision++
	mu.clearLink()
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
	delete(a.users, id)
	a.deleteUserSessionsLocked(id)
	return mu.user.Username, nil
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
	a.deleteUserSessionsLocked(userID)
	return nil
}

// PurgeSessions removes only sessions whose expiry is at or before now.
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

// PurgeStaleSessions removes expired sessions and sessions whose user no
// longer exists or has a different revision.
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

func (a *Accounts) StartSession(ctx context.Context, s account.Session, replaceDigest string, allowRole func(string) bool) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[s.UserID]
	if !ok || mu.user.Disabled || mu.user.Revision != s.Revision {
		return account.StoredUser{}, account.ErrNotFound
	}
	if allowRole != nil && !allowRole(mu.user.Role) {
		return account.StoredUser{}, account.ErrDenied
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
	if existing := a.findUserLocked(func(mu *memUser) bool { return mu.user.Email == u.Email }); existing != nil {
		if existing.user.Username != u.Username || existing.user.Role != u.Role ||
			existing.user.Disabled || existing.user.PasswordHash != "" || existing.user.Issuer != "" ||
			a.digestTakenLocked(digest, existing.user.ID) {
			return "", account.ErrConflict
		}
		existing.linkDigest, existing.linkKind, existing.linkUntil = digest, account.LinkInvite, expires
		return existing.user.ID, nil
	}
	if a.conflictLocked(u, "") || a.digestTakenLocked(digest, "") {
		return "", account.ErrConflict
	}
	a.users[u.ID] = &memUser{
		user:       account.StoredUser{ID: u.ID, Username: u.Username, Email: u.Email, Role: u.Role, Revision: 1},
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
	mu := a.findUserLocked(func(u *memUser) bool { return u.user.Email == email })
	if mu == nil || mu.user.Disabled || mu.user.Issuer != "" || mu.user.PasswordHash == "" || mu.resetAfter.After(now) {
		return "", account.ErrNotFound
	}
	if a.digestTakenLocked(digest, mu.user.ID) {
		return "", account.ErrConflict
	}
	mu.linkDigest, mu.linkKind, mu.linkUntil, mu.resetAfter = digest, account.LinkReset, expires, nextAllowed
	return mu.user.Username, nil
}

func (a *Accounts) FindLink(ctx context.Context, digest string, kind account.LinkKind, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu := a.findUserLocked(func(u *memUser) bool {
		return u.linkDigest == digest && u.linkKind == kind && u.linkUntil.After(now) && !u.user.Disabled
	})
	if mu == nil {
		return "", account.ErrNotFound
	}
	return mu.user.ID, nil
}

func (a *Accounts) RedeemLink(ctx context.Context, userID, digest string, kind account.LinkKind, passwordHash string, now time.Time) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mu, ok := a.users[userID]
	if !ok || mu.user.Disabled || mu.user.Issuer != "" ||
		mu.linkDigest != digest || mu.linkKind != kind || !mu.linkUntil.After(now) ||
		(kind == account.LinkInvite && mu.user.PasswordHash != "") ||
		(kind == account.LinkReset && mu.user.PasswordHash == "") {
		return "", "", account.ErrNotFound
	}
	mu.user.PasswordHash = passwordHash
	mu.user.Revision++
	mu.clearLink()
	return mu.user.Username, mu.user.Email, nil
}

func (a *Accounts) ClearLink(ctx context.Context, digest string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if mu := a.findUserLocked(func(u *memUser) bool { return u.linkDigest == digest }); mu != nil {
		mu.clearLink()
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
			mu.clearLink()
		}
	}
	return nil
}
