// Command web demonstrates a local OIDC login with an application-owned SCS
// session. It listens only on loopback. See the accompanying README.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/store/memory"
)

const address = "127.0.0.1:8080"

func main() {
	auth := login.PublicClient()
	if secret := os.Getenv("OIDC_CLIENT_SECRET"); secret != "" {
		auth = login.ClientSecretBasic(secret)
	}
	cfg := login.Config{
		CookiePrefix: "demo", AllowLoopbackHTTP: true,
		Providers: []login.Provider{{
			Key: "work", Issuer: os.Getenv("OIDC_ISSUER"), ClientID: os.Getenv("OIDC_CLIENT_ID"),
			Auth: auth, CallbackURL: "http://" + address + "/callback",
			ReturnPrefix: "/account", Fallback: "/account",
			Scopes: []string{"email"}, UserInfo: login.WhenEmailOrVerificationMissing,
		}},
	}
	h, err := handler(context.Background(), cfg, os.Getenv("ALLOWED_EMAIL"))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: address, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("Open http://%s", address)
	log.Fatal(srv.ListenAndServe())
}

func handler(ctx context.Context, cfg login.Config, allowed string) (http.Handler, error) {
	if allowed == "" {
		return nil, errors.New("set ALLOWED_EMAIL to the one address allowed to sign in")
	}
	store, err := memory.NewAttempts(128)
	if err != nil {
		return nil, err
	}
	cfg.Store = store
	client, err := login.New(ctx, cfg)
	if err != nil {
		return nil, err
	}

	sessions := scs.New()
	sessions.Lifetime = 30 * time.Minute
	sessions.Cookie.Name = "demo_session"
	sessions.Cookie.HttpOnly = true
	sessions.Cookie.SameSite = http.SameSiteLaxMode
	sessions.Cookie.Secure = !cfg.AllowLoopbackHTTP
	denied := errors.New("account not admitted")
	signIn := func(w http.ResponseWriter, r *http.Request, id login.Identity) error {
		email, ok := id.VerifiedEmail()
		if !ok || email != allowed {
			return denied
		}
		if err := sessions.RenewToken(r.Context()); err != nil {
			return err
		}
		sessions.Put(r.Context(), "email", email)
		return nil
	}
	failed := func(w http.ResponseWriter, r *http.Request, err error) {
		var f *login.Failure
		switch {
		case errors.Is(err, denied):
			http.Error(w, "Account not admitted", http.StatusForbidden)
		case errors.As(err, &f) && f.Kind == login.Denied:
			http.Error(w, "Start sign-in again", http.StatusBadRequest)
		case errors.As(err, &f) && f.Kind == login.Limited:
			http.Error(w, "Finish a pending sign-in or wait five minutes", http.StatusTooManyRequests)
		default:
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		}
	}
	web, err := loginhttp.New(loginhttp.Config{Client: client})
	if err != nil {
		return nil, err
	}
	start, callback, err := web.Handlers(cfg.Providers[0].Key, signIn, failed)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<a href="/login">Sign in</a>`)
	})
	mux.HandleFunc("GET /login", start)
	mux.HandleFunc("GET /callback", callback)
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if sessions.GetString(r.Context(), "email") != allowed {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		fmt.Fprint(w, `<p>Signed in.</p><form action="/logout" method="post"><button>Sign out</button></form>`)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		if err := sessions.Destroy(r.Context()); err != nil {
			http.Error(w, "Sign-out failed", 500)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	return http.NewCrossOriginProtection().Handler(sessions.LoadAndSave(mux)), nil
}
