package logintest_test

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/logintest"
)

func TestIssuerIdentity(t *testing.T) {
	issuer := logintest.New(t)
	issuer.SetUserInfo(map[string]any{"sub": "sentinel", "groups": []string{"global"}})

	t.Run("id_token_claims", func(t *testing.T) {
		id := issuer.Identity(t, map[string]any{
			"sub":            "user-1",
			"email":          "alice@example.org",
			"email_verified": true,
			"name":           "Alice",
			"hd":             "example.org",
			"roles":          []string{"viewer"},
		}, nil)
		email, ok := id.VerifiedEmail()
		if !ok || email != "alice@example.org" {
			t.Fatalf("VerifiedEmail() = %q, %v", email, ok)
		}
		if id.Subject != "user-1" || id.Name != "Alice" || id.Source("email") != login.IDToken {
			t.Fatalf("unexpected identity: %+v", id)
		}
		if hd, ok := id.TokenString("hd"); !ok || hd != "example.org" {
			t.Fatalf("TokenString(hd) = %q, %v", hd, ok)
		}
		if roles, ok := id.TokenStrings("roles"); !ok || !slices.Equal(roles, []string{"viewer"}) {
			t.Fatalf("TokenStrings(roles) = %v, %v", roles, ok)
		}
		if raw, src, ok := id.RawClaim("hd"); !ok || src != login.IDToken || string(raw) != `"example.org"` {
			t.Fatalf("RawClaim(hd) = %s, %v, %v", raw, src, ok)
		}
	})

	t.Run("userinfo_claims_without_email", func(t *testing.T) {
		id := issuer.Identity(t, map[string]any{"sub": "user-2"}, map[string]any{
			"groups": []string{"ops", "dev"},
		})
		if id.Subject != "user-2" || id.Email != "" || id.Source("email") != login.Missing {
			t.Fatalf("unexpected identity: %+v", id)
		}
		groups, ok := id.ClaimStrings("groups")
		if !ok || !slices.Equal(groups, []string{"ops", "dev"}) {
			t.Fatalf("ClaimStrings(groups) = %v, %v", groups, ok)
		}
		if id.Source("groups") != login.UserInfo {
			t.Fatalf("Source(groups) = %v, want UserInfo", id.Source("groups"))
		}
		if _, ok := id.TokenStrings("groups"); ok {
			t.Fatal("UserInfo claim satisfied TokenStrings")
		}
	})

	t.Run("userinfo_verified_email", func(t *testing.T) {
		id := issuer.Identity(t, map[string]any{"sub": "user-3"}, map[string]any{
			"email":          "bob@example.org",
			"email_verified": true,
		})
		email, ok := id.VerifiedEmail()
		if !ok || email != "bob@example.org" || id.Source("email") != login.UserInfo {
			t.Fatalf("VerifiedEmail() = %q, %v, source=%v", email, ok, id.Source("email"))
		}
	})

	t.Run("concurrent_calls_isolated", func(t *testing.T) {
		var wg sync.WaitGroup
		for n := range 8 {
			wg.Go(func() {
				sub := fmt.Sprintf("conc-%d", n)
				group := fmt.Sprintf("grp-%d", n)
				id := issuer.Identity(t, map[string]any{"sub": sub}, map[string]any{"groups": []string{group}})
				groups, ok := id.ClaimStrings("groups")
				if !ok || id.Subject != sub || !slices.Equal(groups, []string{group}) {
					t.Errorf("got sub=%q groups=%v ok=%v, want sub=%q groups=[%s]", id.Subject, groups, ok, sub, group)
				}
			})
		}
		wg.Wait()
	})

	t.Run("isolated_from_provider_userinfo", func(t *testing.T) {
		iso := logintest.New(t)
		iso.Provider.UserInfo = login.UserInfoBestEffort
		iso.Provider.UserInfoClaims = []string{"team"}
		iso.SetUserInfo(map[string]any{"sub": "person-1", "team": "global-team"})
		id := iso.Identity(t, nil, nil)
		if team, ok := id.ClaimString("team"); ok || team != "" {
			t.Fatalf("Identity(t, nil, nil) inherited global UserInfo claim team=%q (%v)", team, ok)
		}
	})

	t.Run("overlapping_email_skips_userinfo_cleanly", func(t *testing.T) {
		id := issuer.Identity(t, map[string]any{
			"sub":            "user-overlap",
			"email":          "carol@example.org",
			"email_verified": true,
		}, map[string]any{
			"email":          "carol@example.org",
			"email_verified": true,
		})
		email, ok := id.VerifiedEmail()
		if !ok || email != "carol@example.org" || id.Source("email") != login.IDToken {
			t.Fatalf("VerifiedEmail() = %q, %v, source=%v", email, ok, id.Source("email"))
		}
	})
}
