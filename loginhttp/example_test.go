package loginhttp_test

import (
	"context"
	"net/http"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/store/memory"
)

func ExampleNew() {
	var signIn loginhttp.SignIn
	var failed loginhttp.Failed
	ctx := context.Background()

	store, err := memory.NewAttempts(1000)
	if err != nil {
		return
	}
	client, err := login.New(ctx, login.Config{
		Store:        store,
		CookiePrefix: "reports",
		Providers: []login.Provider{{
			Key:          "work",
			Issuer:       "https://id.example.org",
			ClientID:     "reports",
			Auth:         login.PublicClient(),
			CallbackURL:  "https://reports.example.org/auth/callback",
			Scopes:       []string{"email", "profile"},
			ReturnPrefix: "/reports",
			Fallback:     "/reports",
		}},
	})
	if err != nil {
		return
	}
	web, err := loginhttp.New(loginhttp.Config{Client: client})
	if err != nil {
		return
	}
	start, callback, err := web.Handlers("work", signIn, failed)
	if err != nil {
		return
	}
	http.HandleFunc("GET /auth/sso", start)
	http.HandleFunc("GET /auth/callback", callback)
}
