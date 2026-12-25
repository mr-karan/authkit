package accounthttp_test

import (
	"context"
	"net/http"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/store/memory"
)

func ExampleWeb_PasskeyHandler() {
	accounts, err := account.New(account.Config{
		Store: memory.NewAccounts(), Origin: "https://reports.example.org", CookieName: "reports",
		Passwords: true, Passkeys: &account.PasskeyConfig{DisplayName: "Reports"},
	})
	if err != nil {
		return
	}
	web, err := accounthttp.New(accounthttp.Config{Accounts: accounts})
	if err != nil {
		return
	}
	defer web.Close()
	handler, err := web.PasskeyHandler()
	if err != nil {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/passkeys", handler)
	mux.Handle("/auth/passkeys/", handler)
}

func ExampleNew() {
	var accounts *account.Service // from account.New
	var reports http.Handler
	mux := http.NewServeMux()

	web, err := accounthttp.New(accounthttp.Config{
		Accounts: accounts,
		Fallback: "/reports",
	})
	if err != nil {
		return
	}
	defer web.Close()

	guarded, err := web.Require("reports.read", reports)
	if err != nil {
		return
	}
	mux.Handle("/auth/", web.Routes())
	mux.Handle("GET /reports", guarded)

	_ = web.Shutdown(context.Background())
}
