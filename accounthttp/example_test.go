package accounthttp_test

import (
	"context"
	"net/http"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
)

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
