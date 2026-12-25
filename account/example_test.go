package account_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
)

var errNotAdmitted = errors.New("not admitted")

// The application decides who may sign in and with which role. The account
// service creates the account on first sign-in and stores the groups.
func ExampleService_AdmitOIDC() {
	var accounts *account.Service // from account.New
	var web *loginhttp.Web        // from loginhttp.New
	admit := func(ctx context.Context, id login.Identity) (account.Admission, error) {
		email, ok := id.VerifiedEmail()
		if !ok || !login.DomainIn(email, []string{"example.org"}) {
			return account.Admission{}, errNotAdmitted
		}
		groups, _ := id.ClaimStrings("groups")
		role := "viewer"
		if slices.Contains(groups, "report-admins") {
			role = "admin"
		}
		return account.Admission{Username: strings.Split(email, "@")[0], Email: email,
			Role: role, Groups: groups, Create: true}, nil
	}
	failed := func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "Sign-in refused", http.StatusForbidden)
	}
	start, callback, err := web.Handlers("work", accounts.AdmitOIDC(admit), failed)
	if err != nil {
		return
	}
	http.HandleFunc("GET /auth/sso", start)
	http.HandleFunc("GET /auth/callback", callback)
}

// Run from a trusted administrative command after authorizing the operator.
func ExampleService_AdminDeleteAllPasskeys() {
	var accounts *account.Service // from account.New with passkeys enabled
	ctx := context.Background()
	id, err := accounts.LookupID(ctx, "sam")
	if err != nil {
		return
	}
	if err := accounts.Disable(ctx, id); err != nil {
		return
	}
	if err := accounts.AdminDeleteAllPasskeys(ctx, id); err != nil {
		return // Leave the account disabled and retry cleanup.
	}
	// Verify account ownership and arrange recovery before enabling it.
}

// Protect guards an application's own form handler with the same origin
// check as the account routes.
func ExampleService_Protect() {
	var accounts *account.Service // from account.New
	http.Handle("POST /reports/{id}/archive", accounts.Protect(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			user, err := accounts.Authenticate(r)
			if err != nil || !user.Can("reports.edit") {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})))
}
