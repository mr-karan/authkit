package accountcli_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accountcli"
	"github.com/mr-karan/authkit/store/memory"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func service(t *testing.T) *account.Service {
	t.Helper()
	s, err := account.New(account.Config{
		Store:      memory.NewAccounts(),
		Origin:     "https://app.example",
		CookieName: "app",
		Passwords:  true,
		Roles:      map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
	})
	check(t, err)
	return s
}

func TestRun(t *testing.T) {
	ctx := t.Context()
	s := service(t)
	var out bytes.Buffer
	var secrets []string
	run := func(stdin string, args ...string) error {
		t.Helper()
		err := accountcli.Run(ctx, s, args, strings.NewReader(stdin), &out)
		for _, secret := range secrets {
			if strings.Contains(out.String(), secret) || (err != nil && strings.Contains(err.Error(), secret)) {
				t.Fatalf("%v printed a secret", args)
			}
		}
		return err
	}
	signIn := func(username, password string) error {
		return s.SignInPassword(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), username, password)
	}
	password := func() string { p := rand.Text(); secrets = append(secrets, p); return p }

	first := password()
	check(t, run(first+"\n", "add", "--role", "admin", "--email", "alice@example.org", "--password-stdin", "alice"))
	check(t, signIn("alice", first))
	if !strings.Contains(out.String(), "alice") {
		t.Fatalf("add printed %q", out.String())
	}

	// Flags may follow the username, as in a container entrypoint.
	if err := run(password(), "add", "alice", "--role", "admin", "--email", "other@example.org", "--password-stdin"); !errors.Is(err, account.ErrConflict) {
		t.Fatalf("duplicate add: %v", err)
	}
	check(t, run(password(), "add", "alice", "--role", "admin", "--email", "alice@example.org", "--password-stdin", "--if-absent"))
	check(t, signIn("alice", first))

	file := filepath.Join(t.TempDir(), "password")
	second := password()
	check(t, os.WriteFile(file, []byte(second+"\r\n"), 0o600))
	check(t, run("", "add", "--role", "member", "--email", "bob@example.org", "--password-file", file, "bob"))
	check(t, signIn("bob", second))

	third := password()
	check(t, run(third, "passwd", "--password-stdin", "alice"))
	if signIn("alice", first) == nil {
		t.Fatal("old password still works")
	}
	check(t, signIn("alice", third))

	check(t, run("", "add", "--role", "member", "--oidc-issuer", "https://idp.example", "--oidc-subject", "s-1", "sam"))
	check(t, run("", "role", "bob", "admin"))
	check(t, run("", "disable", "bob"))
	if signIn("bob", second) == nil {
		t.Fatal("disabled account signed in")
	}
	check(t, run("", "enable", "bob"))
	check(t, run("", "revoke", "bob"))

	out.Reset()
	check(t, run("", "list"))
	listing := out.String()
	for _, want := range []string{"USERNAME", "alice", "admin", "bob", "sam", "oidc", "local", "bob@example.org"} {
		if !strings.Contains(listing, want) {
			t.Fatalf("list lacks %q:\n%s", want, listing)
		}
	}
	if strings.Contains(listing, "argon2") {
		t.Fatal("list printed a hash")
	}
	check(t, run("", "delete", "bob"))
	if _, err := s.LookupID(ctx, "bob"); err == nil {
		t.Fatal("bob not deleted")
	}

	for _, args := range [][]string{
		{"role", "ghost", "admin"},
		{"disable", "ghost"},
		{"delete", "ghost"},
		{"passwd", "--password-stdin", "ghost"},
		{"role", "alice", "owner"},
		{"passwd", "--password-stdin", "sam"},
	} {
		if err := run(password(), args...); err == nil || errors.Is(err, accountcli.ErrUsage) {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if err := run("short", "passwd", "--password-stdin", "alice"); !errors.Is(err, account.ErrPassword) {
		t.Fatalf("short password: %v", err)
	}
}

func TestCustomMinPasswordLengthMessage(t *testing.T) {
	s, err := account.New(account.Config{
		Store:             memory.NewAccounts(),
		Origin:            "https://app.example",
		CookieName:        "app",
		Passwords:         true,
		MinPasswordLength: 10,
		Roles:             map[string][]string{"member": {"view"}},
	})
	check(t, err)

	err = accountcli.Run(t.Context(), s, []string{"add", "--role", "member", "--email", "a@example.org", "--password-stdin", "alice"}, strings.NewReader("short\n"), io.Discard)
	var ce *accountcli.Error
	if !errors.Is(err, account.ErrPassword) || !errors.As(err, &ce) || ce.Usage || !strings.Contains(ce.Reason, "at least 10 characters") {
		t.Fatalf("got %v, want *accountcli.Error wrapping ErrPassword mentioning 10 characters", err)
	}
	if strings.Contains(ce.Error(), "account:") || ce.Error() != ce.Reason {
		t.Fatalf("error duplicated wrapped cause: %q", ce.Error())
	}
}

func TestAddWithoutRoles(t *testing.T) {
	ctx := t.Context()
	s, err := account.New(account.Config{
		Store:      memory.NewAccounts(),
		Origin:     "https://app.example",
		CookieName: "app",
		Passwords:  true,
		Roles:      nil,
	})
	check(t, err)

	var out bytes.Buffer
	pw := rand.Text()
	check(t, accountcli.Run(ctx, s, []string{"add", "--email", "alice@example.org", "--password-stdin", "alice"}, strings.NewReader(pw+"\n"), &out))
	check(t, s.SignInPassword(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), "alice", pw))
	check(t, accountcli.Run(ctx, s, []string{"add", "--oidc-issuer", "https://idp.example", "--oidc-subject", "s-1", "sam"}, nil, &out))

	records, err := s.List(ctx)
	check(t, err)
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}
	for _, r := range records {
		if r.Role != "" {
			t.Fatalf("account %q got role %q, want empty", r.Username, r.Role)
		}
	}
}

func TestUsage(t *testing.T) {
	s := service(t)
	secret := rand.Text()
	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"add", "--password=" + secret, "--role", "member", "--email", "a@example.org", "alice"},
		{"add", "--password", secret, "--role", "member", "--email", "a@example.org", "alice"},
		{"add", "--password-stdin=" + secret, "--role", "member", "--email", "a@example.org", "alice"},
		{"add", "--role", "member", "--email", "a@example.org", "alice", secret},
		{"add", "--role", "member", "--email", "a@example.org", "alice"},
		{"add", "--role", "member", "--email", "a@example.org", "--password-stdin", "--password-file", "x", "alice"},
		{"add", "--email", "a@example.org", "--password-stdin", "alice"},
		{"add", "--role", "member", "--password-stdin", "alice"},
		{"add", "--role", "member", "--oidc-issuer", "https://idp.example", "alice"},
		{"add", "--role", "member", "--oidc-issuer", "https://idp.example", "--oidc-subject", "s", "--password-stdin", "alice"},
		{"passwd", "alice"},
		{"role", "alice"},
		{"list", "extra"},
	} {
		var out bytes.Buffer
		err := accountcli.Run(t.Context(), s, args, strings.NewReader(secret), &out)
		var ce *accountcli.Error
		if !errors.Is(err, accountcli.ErrUsage) || !errors.As(err, &ce) || !ce.Usage || ce.Err != nil {
			t.Fatalf("%v: got %T %v, want usage *accountcli.Error", args, err, err)
		}
		if strings.Contains(ce.Error(), "\n") || ce.Error() != ce.Reason {
			t.Fatalf("%v: usage error should be a single line Reason: %q", args, ce.Error())
		}
		if strings.Contains(err.Error()+out.String(), secret) {
			t.Fatalf("%v echoed an argument", args)
		}
	}
	var out bytes.Buffer
	check(t, accountcli.Run(t.Context(), s, []string{"help"}, nil, &out))
	if !strings.Contains(out.String(), "--password-stdin") {
		t.Fatalf("help printed %q", out.String())
	}
}

func TestPasswordSources(t *testing.T) {
	s := service(t)
	add := func(stdin io.Reader, source ...string) error {
		args := append([]string{"add", "--role", "member", "--email", "a@example.org"}, source...)
		return accountcli.Run(t.Context(), s, append(args, "alice"), stdin, io.Discard)
	}

	// A mistyped --password-file may be the password itself.
	secret := rand.Text()
	err := add(strings.NewReader(""), "--password-file", secret)
	var path *os.PathError
	var ce *accountcli.Error
	if err == nil || !errors.As(err, &ce) || ce.Usage || ce.Err != nil || strings.Contains(err.Error(), secret) || errors.As(err, &path) {
		t.Fatalf("missing password file: %v", err)
	}

	empty := filepath.Join(t.TempDir(), "empty")
	check(t, os.WriteFile(empty, nil, 0o600))
	devNull, err := os.Open(os.DevNull)
	check(t, err)
	defer devNull.Close()
	for name, err := range map[string]error{
		"empty stdin":  add(strings.NewReader(""), "--password-stdin"),
		"blank line":   add(strings.NewReader("\n"), "--password-stdin"),
		"empty file":   add(nil, "--password-file", empty),
		"/dev/null in": add(devNull, "--password-stdin"),
	} {
		if err == nil || !strings.Contains(err.Error(), "empty password") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A username that names no account may be a password typed in the wrong
// place, so no subcommand prints it. A found account's name is printed.
func TestUnknownUsernameNotPrinted(t *testing.T) {
	ctx := t.Context()
	s := service(t)
	var out bytes.Buffer
	run := func(args ...string) error {
		out.Reset()
		return accountcli.Run(ctx, s, args, strings.NewReader(rand.Text()+"\n"), &out)
	}
	check(t, run("add", "--role", "admin", "--email", "alice@example.org", "--password-stdin", "alice"))
	secret := strings.ToLower(rand.Text())
	for _, args := range [][]string{
		{"passwd", "--password-stdin", secret},
		{"role", secret, "admin"},
		{"disable", secret},
		{"enable", secret},
		{"revoke", secret},
		{"delete", secret},
		{"add", "--role", "admin", "--email", "alice@example.org", "--password-stdin", secret},
		{"add", "--role", "owner", "--email", "new@example.org", "--password-stdin", secret},
		{"add", "--role", "admin", "--email", "alice@example.org", "--oidc-issuer", "https://idp.example", "--oidc-subject", "s-1", secret},
	} {
		err := run(args...)
		if err == nil {
			t.Fatalf("%s succeeded", args[0])
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(out.String(), secret) {
			t.Fatalf("%s printed the argument", args[0])
		}
		if args[0] != "add" && !strings.Contains(err.Error(), "no such account") {
			t.Fatalf("%s: %v", args[0], err)
		}
	}
	if err := run("enable", "alice"); err == nil || !strings.Contains(err.Error(), `"alice"`) {
		t.Fatalf("found account not named: %v", err)
	}
}

func TestNilError(t *testing.T) {
	var err *accountcli.Error
	if err.Error() != "" {
		t.Fatalf("nil Error() = %q, want empty", err.Error())
	}
	if err.Unwrap() != nil {
		t.Fatalf("nil Unwrap() = %v, want nil", err.Unwrap())
	}
	if errors.Is(err, accountcli.ErrUsage) {
		t.Fatal("nil Error matched ErrUsage")
	}
}
