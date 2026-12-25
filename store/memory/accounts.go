// Package memory provides in-memory stores for authkit with no external storage
// dependencies. They are safe for concurrent use, start no goroutines, and lose
// state on process restart.
package memory

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/mr-karan/authkit/account"
)

type oidcKey struct{ issuer, subject string }

// Accounts stores accounts and browser sessions under one lock.
type Accounts struct {
	sessionStore
	keys       map[string]account.StoredPasskey
	ceremonies map[string]account.Ceremony
	users      map[string]*account.StoredUser
	byUsername map[string]string
	byEmail    map[string]string
	byOIDC     map[oidcKey]string
	byLink     map[string]string
}

// NewAccounts creates an empty in-memory account store.
func NewAccounts() *Accounts {
	return &Accounts{
		sessionStore: newSessionStore(),
		keys:         make(map[string]account.StoredPasskey), ceremonies: make(map[string]account.Ceremony),
		users:      make(map[string]*account.StoredUser),
		byUsername: make(map[string]string),
		byEmail:    make(map[string]string),
		byOIDC:     make(map[oidcKey]string),
		byLink:     make(map[string]string),
	}
}

var (
	_ account.Store                = (*Accounts)(nil)
	_ account.SessionStore         = (*Accounts)(nil)
	_ account.SessionAuthenticator = (*Accounts)(nil)
	_ account.AccountTx            = (*accountTx)(nil)
	_ account.SessionTx            = (*accountTx)(nil)
)

func cloneUser(u account.StoredUser) account.StoredUser {
	if len(u.Groups) == 0 {
		u.Groups = nil
	} else {
		u.Groups = slices.Clone(u.Groups)
	}
	return u
}

func (a *Accounts) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.get(by)
}

func (a *Accounts) get(by account.Lookup) (account.StoredUser, error) {
	keys := 0
	for _, key := range [...]string{by.ID, by.Username, by.Email, by.Issuer, by.LinkDigest} {
		if key != "" {
			keys++
		}
	}
	if keys != 1 || (by.Issuer == "") != (by.Subject == "") {
		return account.StoredUser{}, errors.New("memory: invalid account lookup")
	}
	id := by.ID
	switch {
	case by.Username != "":
		id = a.byUsername[by.Username]
	case by.Email != "":
		id = a.byEmail[by.Email]
	case by.Issuer != "":
		id = a.byOIDC[oidcKey{by.Issuer, by.Subject}]
	case by.LinkDigest != "":
		id = a.byLink[by.LinkDigest]
	}
	u := a.users[id]
	if u == nil {
		return account.StoredUser{}, account.ErrNotFound
	}
	return cloneUser(*u), nil
}

func (a *Accounts) List(ctx context.Context) ([]account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]account.StoredUser, 0, len(a.users))
	for _, u := range a.users {
		out = append(out, cloneUser(*u))
	}
	slices.SortFunc(out, func(x, y account.StoredUser) int {
		return cmp.Compare(x.Username, y.Username)
	})
	return out, nil
}

func (a *Accounts) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, err := a.liveSession(digest, now)
	if err != nil {
		return account.StoredUser{}, err
	}
	u := a.users[sess.UserID]
	if u == nil || u.Disabled || u.Revision != sess.Revision {
		return account.StoredUser{}, account.ErrNotFound
	}
	return cloneUser(*u), nil
}

type accountTx struct {
	a    *Accounts
	undo []func()
	done bool
}

// Tx holds the store lock until the callback commits or all writes are undone.
func (a *Accounts) Tx(ctx context.Context, fn func(account.AccountTx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return errors.New("memory: nil transaction callback")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	tx := &accountTx{a: a}
	committed := false
	defer func() {
		tx.done = true
		if !committed {
			for i := len(tx.undo) - 1; i >= 0; i-- {
				tx.undo[i]()
			}
		}
		tx.undo = nil
	}()
	err := fn(tx)
	committed = err == nil
	return err
}

func (tx *accountTx) check(ctx context.Context) error {
	if tx.done {
		return errors.New("memory: transaction closed")
	}
	return ctx.Err()
}

func (tx *accountTx) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if err := tx.check(ctx); err != nil {
		return account.StoredUser{}, err
	}
	return tx.a.get(by)
}

func (a *Accounts) validate(u *account.StoredUser) error {
	switch {
	case u.ID == "" || u.Username == "" || (u.Issuer == "") != (u.Subject == ""):
		return errors.New("memory: invalid account")
	case u.Issuer != "" && (u.PasswordHash != "" || u.Link.Digest != ""):
		return errors.New("memory: oidc account cannot have a password or link")
	case u.Issuer == "" && (u.Email == "" || len(u.Groups) != 0):
		return errors.New("memory: local account requires email and cannot have groups")
	}
	l := u.Link
	if l.Digest == "" {
		if l.Kind != "" || !l.Expires.IsZero() {
			return errors.New("memory: incomplete link")
		}
	} else if (l.Kind != account.LinkInvite && l.Kind != account.LinkReset) || l.Expires.IsZero() {
		return errors.New("memory: invalid link")
	}

	for _, id := range [...]string{
		a.byUsername[u.Username],
		a.byEmail[u.Email],
		a.byOIDC[oidcKey{u.Issuer, u.Subject}],
		a.byLink[l.Digest],
	} {
		if id != "" && id != u.ID {
			return account.ErrConflict
		}
	}
	return nil
}

func (a *Accounts) replace(old, next *account.StoredUser) {
	if old != nil {
		delete(a.users, old.ID)
		delete(a.byUsername, old.Username)
		delete(a.byEmail, old.Email)
		delete(a.byOIDC, oidcKey{old.Issuer, old.Subject})
		delete(a.byLink, old.Link.Digest)
	}
	if next != nil {
		a.users[next.ID] = next
		a.byUsername[next.Username] = next.ID
		if next.Email != "" {
			a.byEmail[next.Email] = next.ID
		}
		if next.Issuer != "" {
			a.byOIDC[oidcKey{next.Issuer, next.Subject}] = next.ID
		}
		if next.Link.Digest != "" {
			a.byLink[next.Link.Digest] = next.ID
		}
	}
}

func (tx *accountTx) replace(old, next *account.StoredUser) {
	tx.undo = append(tx.undo, func() { tx.a.replace(next, old) })
	tx.a.replace(old, next)
}

func (tx *accountTx) Create(ctx context.Context, u account.StoredUser) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if tx.a.users[u.ID] != nil {
		return account.ErrConflict
	}
	if err := tx.a.validate(&u); err != nil {
		return err
	}
	u.Revision = cmp.Or(u.Revision, int64(1))
	u = cloneUser(u)
	tx.replace(nil, &u)
	return nil
}

func (tx *accountTx) Update(ctx context.Context, u account.StoredUser) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	old := tx.a.users[u.ID]
	if old == nil {
		return account.ErrNotFound
	}
	if err := tx.a.validate(&u); err != nil {
		return err
	}
	u = cloneUser(u)
	tx.replace(old, &u)
	return nil
}

func (tx *accountTx) Delete(ctx context.Context, id string) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	old := tx.a.users[id]
	if old == nil {
		return account.ErrNotFound
	}
	for _, k := range tx.a.keys {
		if k.UserID == id {
			tx.removeKey(k)
		}
	}
	for _, c := range tx.a.ceremonies {
		if c.UserID == id {
			tx.removeCeremony(c)
		}
	}
	tx.replace(old, nil)
	return nil
}

func (tx *accountTx) PurgeLinks(ctx context.Context, now time.Time) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for _, id := range tx.a.byLink {
		old := tx.a.users[id]
		if !old.Link.Expires.After(now) {
			next := *old
			next.Link = account.PendingLink{}
			tx.replace(old, &next)
		}
	}
	return nil
}

func (tx *accountTx) CreateSession(ctx context.Context, sess account.Session) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if err := tx.a.insertSession(sess); err != nil {
		return err
	}
	tx.undo = append(tx.undo, func() { tx.a.removeSession(sess) })
	return nil
}

func (tx *accountTx) removeSession(sess account.Session) {
	tx.undo = append(tx.undo, func() { tx.a.insertSession(sess) })
	tx.a.removeSession(sess)
}

func (tx *accountTx) DeleteSession(ctx context.Context, digest string) (string, error) {
	if err := tx.check(ctx); err != nil {
		return "", err
	}
	sess, ok := tx.a.sessions[digest]
	if !ok {
		return "", account.ErrNotFound
	}
	tx.removeSession(sess)
	return sess.UserID, nil
}

func (tx *accountTx) DeleteUserSessions(ctx context.Context, userID string) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for digest := range tx.a.sessionsByUser[userID] {
		tx.removeSession(tx.a.sessions[digest])
	}
	return nil
}

func (tx *accountTx) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for _, sess := range tx.a.sessions {
		u := tx.a.users[sess.UserID]
		if !sess.Expires.After(now) || u == nil || u.Revision != sess.Revision {
			tx.removeSession(sess)
		}
	}
	return nil
}
