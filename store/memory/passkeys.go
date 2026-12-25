package memory

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/mr-karan/authkit/account"
)

var _ account.PasskeyTx = (*accountTx)(nil)

func (a *Accounts) GetPasskey(ctx context.Context, id string) (account.StoredPasskey, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredPasskey{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k, ok := a.keys[id]
	if !ok {
		return account.StoredPasskey{}, account.ErrNotFound
	}
	return k, nil
}

func (tx *accountTx) ListPasskeys(ctx context.Context, userID, rpID string) ([]account.StoredPasskey, error) {
	if err := tx.check(ctx); err != nil {
		return nil, err
	}
	var keys []account.StoredPasskey
	for _, k := range tx.a.keys {
		if k.UserID == userID && k.RPID == rpID {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b account.StoredPasskey) int { return cmp.Compare(a.ID, b.ID) })
	return keys, nil
}

func (tx *accountTx) CreatePasskey(ctx context.Context, k account.StoredPasskey) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if _, ok := tx.a.keys[k.ID]; ok {
		return account.ErrConflict
	}
	if tx.a.users[k.UserID] == nil {
		return account.ErrNotFound
	}
	tx.undo = append(tx.undo, func() { delete(tx.a.keys, k.ID) })
	tx.a.keys[k.ID] = k
	return nil
}

func (tx *accountTx) UpdatePasskey(ctx context.Context, k account.StoredPasskey) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	old, ok := tx.a.keys[k.ID]
	if !ok || old.UserID != k.UserID || old.RPID != k.RPID {
		return account.ErrNotFound
	}
	tx.undo = append(tx.undo, func() { tx.a.keys[k.ID] = old })
	tx.a.keys[k.ID] = k
	return nil
}

func (tx *accountTx) DeletePasskey(ctx context.Context, userID, rpID, id string) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	k, ok := tx.a.keys[id]
	if !ok || k.UserID != userID || k.RPID != rpID {
		return account.ErrNotFound
	}
	tx.removeKey(k)
	return nil
}

func (tx *accountTx) removeKey(k account.StoredPasskey) {
	tx.undo = append(tx.undo, func() { tx.a.keys[k.ID] = k })
	delete(tx.a.keys, k.ID)
}

func (tx *accountTx) CreateCeremony(ctx context.Context, c account.Ceremony) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if _, ok := tx.a.ceremonies[c.Digest]; ok {
		return account.ErrConflict
	}
	if c.UserID != "" && tx.a.users[c.UserID] == nil {
		return account.ErrNotFound
	}
	// Bound abandoned, unauthenticated starts even with many client addresses.
	if len(tx.a.ceremonies) >= account.MaxPendingCeremonies {
		return account.ErrUnavailable
	}
	tx.undo = append(tx.undo, func() { delete(tx.a.ceremonies, c.Digest) })
	tx.a.ceremonies[c.Digest] = c
	return nil
}

func (tx *accountTx) removeCeremony(c account.Ceremony) {
	tx.undo = append(tx.undo, func() { tx.a.ceremonies[c.Digest] = c })
	delete(tx.a.ceremonies, c.Digest)
}

func (tx *accountTx) TakeCeremony(ctx context.Context, d string, now time.Time) (account.Ceremony, error) {
	if err := tx.check(ctx); err != nil {
		return account.Ceremony{}, err
	}
	c, ok := tx.a.ceremonies[d]
	if !ok || !c.Expires.After(now) {
		return account.Ceremony{}, account.ErrNotFound
	}
	tx.removeCeremony(c)
	return c, nil
}

func (tx *accountTx) PurgeCeremonies(ctx context.Context, now time.Time) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for _, c := range tx.a.ceremonies {
		if !c.Expires.After(now) {
			tx.removeCeremony(c)
		}
	}
	return nil
}
