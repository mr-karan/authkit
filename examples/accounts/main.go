// Command accounts runs a disposable, loopback-only password, passkey and OIDC demo.
// It never contacts an SMTP relay. Open the temporary mail directory locally.
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/ratelimit"
	"github.com/mr-karan/authkit/store/memory"
	"github.com/mr-karan/authkit/store/sqlite"
	_ "modernc.org/sqlite"
)

const (
	addr   = "127.0.0.1:8090"
	origin = "http://localhost:8090"
)

//go:embed passkeys.html
var passkeyPage string

type mailbox string

func (m mailbox) Send(ctx context.Context, msg account.Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(string(m), "mail-*.txt")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "To: %s\nSubject: %s\n\n%s\n", msg.To, msg.Subject, msg.Body)
	return errors.Join(err, f.Close())
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	inbox, err := os.MkdirTemp("", "authkit-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(inbox)
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Only this disposable demo database is initialized by the program.
	for _, step := range sqlite.AccountMigrations() {
		if _, err = db.ExecContext(ctx, step); err != nil {
			return err
		}
	}
	st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
	if err != nil {
		return err
	}

	accounts, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "demo", Development: true,
		Passkeys:  &account.PasskeyConfig{DisplayName: "Authkit demo"},
		Passwords: true, Mailer: mailbox(inbox),
		Roles: map[string][]string{
			"member": {"reports.read"},
			"admin":  {"reports.read", "accounts.invite.member"},
		},
		OnError: func(err error) { log.Print(err) },
	})
	if err != nil {
		return err
	}
	web, err := accounthttp.New(accounthttp.Config{
		Accounts: accounts,
		OnError:  func(err error) { log.Print(err) },
	})
	if err != nil {
		return err
	}
	defer web.Close()
	if err := accounts.Invite(ctx, "admin", "admin@example.org", "admin"); err != nil {
		return err
	}

	inviteMember, err := web.InviteHandler("member")
	if err != nil {
		return err
	}
	reports, err := web.Require("reports.read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := account.Current(r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "Reports for %s (%s)\n", u.Username, u.Role)
	}))
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", web.Routes())
	mux.Handle("/invite-member", inviteMember)
	mux.Handle("GET /passkeys", web.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, passkeyPage)
	})))
	mux.Handle("GET /reports", reports)
	useOIDC := os.Getenv("OIDC_ISSUER") != ""
	if useOIDC {
		if err := registerOIDC(ctx, mux, accounts); err != nil {
			return err
		}
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<title>Accounts</title><h1>Accounts</h1>
        <p><a href="/auth/login">Sign in with a password</a></p>
        <p><a href="/passkeys">Sign in with or manage passkeys</a></p>
        <p><a href="/reports">View reports</a></p>
        <p><a href="/invite-member">Invite a member</a></p>
        <p><a href="/auth/change">Change password</a></p>
        <form method="post" action="/auth/logout"><button>Sign out</button></form>`)
		if useOIDC {
			fmt.Fprint(w, `<p><a href="/sso">Use SSO</a></p>`)
		}
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("Open %s and find the admin invitation in %s", origin, inbox)
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(srv.Shutdown(shutdown), web.Shutdown(shutdown))
	}
}

func registerOIDC(ctx context.Context, mux *http.ServeMux, accounts *account.Service) error {
	issuer, domain := os.Getenv("OIDC_ISSUER"), os.Getenv("OIDC_DOMAIN")
	// Admit verified addresses in one domain as members, creating the
	// account on first sign-in. The local part becomes the username.
	admit := func(_ context.Context, id login.Identity) (account.Admission, error) {
		email, ok := id.VerifiedEmail()
		if !ok || !login.DomainIn(email, []string{domain}) {
			return account.Admission{}, errors.New("not admitted")
		}
		name, _, _ := strings.Cut(email, "@")
		return account.Admission{Username: name, Email: email, Role: "member", Create: true}, nil
	}
	store, err := memory.NewAttempts(128)
	if err != nil {
		return err
	}
	client, err := login.New(ctx, login.Config{
		Store: store, CookiePrefix: "demo", AllowLoopbackHTTP: true,
		Providers: []login.Provider{{
			Key: "work", Issuer: issuer, ClientID: os.Getenv("OIDC_CLIENT_ID"),
			CallbackURL: origin + "/callback", Auth: login.PublicClient(),
			Scopes: []string{"email"}, ReturnPrefix: "/reports", Fallback: "/reports",
		}},
	})
	if err != nil {
		return err
	}
	limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{})
	if err != nil {
		return err
	}
	oidcWeb, err := loginhttp.New(loginhttp.Config{
		Client: client, Limiter: limiter, Limit: 20, Window: time.Minute,
	})
	if err != nil {
		return err
	}
	start, finish, err := oidcWeb.Handlers("work", accounts.AdmitOIDC(admit),
		func(w http.ResponseWriter, r *http.Request, err error) { http.Error(w, "Sign-in failed", 403) })
	if err != nil {
		return err
	}
	mux.HandleFunc("GET /sso", start)
	mux.HandleFunc("GET /callback", finish)
	return nil
}
