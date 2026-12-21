// Package accountcli runs administrative account commands, so an
// application can offer them as a subcommand such as "app user add alice".
// It reads passwords from standard input or a file, never from arguments,
// and never prints a password, hash, token or session. It names an account
// only after finding it, because an unknown username may be a password typed
// in the wrong place.
//
//	err := accountcli.Run(ctx, accounts, os.Args[2:], os.Stdin, os.Stdout)
//	if errors.Is(err, accountcli.ErrUsage) {
//	    fmt.Fprintf(os.Stderr, "%s\n\n%s", err, accountcli.Usage)
//	    os.Exit(2)
//	}
package accountcli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
)

// ErrUsage reports a malformed command. Run matches it via errors.Is on any
// returned *Error with Usage set to true. Because Error.Error omits the
// command list, callers that want to show usage text should print Usage too.
var ErrUsage = errors.New("accountcli: invalid command")

// Error describes a failed Run invocation. Reason is a single user-facing line
// with no command usage block and no wrapped error suffix, and never echoes
// secrets, file paths, or unknown usernames.
type Error struct {
	Reason string
	Usage  bool
	Err    error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Reason
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *Error) Is(target error) bool { return e != nil && e.Usage && target == ErrUsage }

// Usage describes the commands Run accepts.
const Usage = `Commands:
  add [--role ROLE] --email ADDRESS (--password-stdin | --password-file PATH) [--if-absent] USERNAME
      Create a local account with a password.
  add [--role ROLE] --oidc-issuer URL --oidc-subject SUBJECT [--email ADDRESS] [--if-absent] USERNAME
      Provision an account for an exact OIDC identity.
  passwd (--password-stdin | --password-file PATH) USERNAME
      Replace a local password and end every session of the account.
  role USERNAME ROLE      Change the account's role.
  disable USERNAME        End every session and refuse sign-in.
  enable USERNAME         Allow sign-in again. Old sessions stay ended.
  revoke USERNAME         End every session of the account.
  delete USERNAME         Remove the account and its sessions.
  list                    Show every account.

Flags may follow the username. --role is required when roles are configured.
--if-absent succeeds without changes when the username exists.
--password-stdin reads one line from standard input, which must not be a
terminal. A password file holds one line.
`

// Run executes one command against svc. args excludes the program and
// subcommand names, for example []string{"add", "--role", "admin", ...}.
// Results go to stdout. The help command prints Usage. Command and validation
// failures return *Error (usage errors match errors.Is(err, ErrUsage) and
// omit Usage, so print Usage if desired); stdout write errors are returned
// as-is. Pass the same svc configuration as the server so roles and password
// policy match.
func Run(ctx context.Context, svc *account.Service, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return usage("missing command")
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	role := fs.String("role", "", "")
	email := fs.String("email", "", "")
	fromStdin := fs.Bool("password-stdin", false, "")
	fromFile := fs.String("password-file", "", "")
	ifAbsent := fs.Bool("if-absent", false, "")
	issuer := fs.String("oidc-issuer", "", "")
	subject := fs.String("oidc-subject", "", "")
	names, err := parse(fs, args)
	if err != nil {
		return err
	}
	allowed := map[string][]string{
		"add":    {"role", "email", "password-stdin", "password-file", "if-absent", "oidc-issuer", "oidc-subject"},
		"passwd": {"password-stdin", "password-file"},
	}
	arity := map[string]int{"add": 1, "passwd": 1, "role": 2, "disable": 1, "enable": 1, "revoke": 1, "delete": 1, "list": 0, "help": 0}
	want, known := arity[cmd]
	if !known {
		return usage("unknown command")
	}
	var extra bool
	fs.Visit(func(f *flag.Flag) {
		ok := false
		for _, name := range allowed[cmd] {
			ok = ok || name == f.Name
		}
		extra = extra || !ok
	})
	if extra {
		return usage("flag not accepted by " + cmd)
	}
	if len(names) != want {
		return usage(fmt.Sprintf("%s takes %d argument(s)", cmd, want))
	}
	oidc := *issuer != "" || *subject != ""
	if (cmd == "passwd" || (cmd == "add" && !oidc)) && *fromStdin == (*fromFile != "") {
		return usage("give exactly one of --password-stdin and --password-file")
	}
	read := func() (string, error) { return password(*fromFile, stdin) }

	switch cmd {
	case "help":
		_, err := io.WriteString(stdout, Usage)
		return err
	case "list":
		return list(ctx, svc, stdout)
	case "add":
		switch {
		case svc.HasRoles() && *role == "":
			return usage("add needs --role")
		case oidc && (*issuer == "" || *subject == ""):
			return usage("add needs both --oidc-issuer and --oidc-subject")
		case oidc && (*fromStdin || *fromFile != ""):
			return usage("an OIDC account has no password")
		case !oidc && *email == "":
			return usage("a local account needs --email")
		}
		if *ifAbsent {
			if _, err := svc.LookupID(ctx, names[0]); err == nil {
				return say(stdout, "%s exists, unchanged\n", names[0])
			}
		}
		if oidc {
			err = svc.ProvisionOIDC(ctx, names[0], *email, *role, login.ExternalID{Issuer: *issuer, Subject: *subject})
		} else {
			var pw string
			if pw, err = read(); err != nil {
				return err
			}
			_, err = svc.CreateLocal(ctx, names[0], *email, *role, pw)
		}
		if errors.Is(err, account.ErrConflict) && *ifAbsent {
			if _, lookup := svc.LookupID(ctx, names[0]); lookup == nil {
				return say(stdout, "%s exists, unchanged\n", names[0])
			}
		}
		if err != nil {
			return failure("add", "", err, "invalid username, email, role or identity", svc.MinPasswordLength())
		}
		return say(stdout, "created %s\n", names[0])
	}

	id, err := svc.LookupID(ctx, names[0])
	if err != nil {
		return failure(cmd, "", err, "no such account", svc.MinPasswordLength())
	}
	var done string
	switch cmd {
	case "passwd":
		var pw string
		if pw, err = read(); err != nil {
			return err
		}
		err, done = svc.SetPassword(ctx, id, pw), "set the password of"
	case "role":
		err, done = svc.SetRole(ctx, id, names[1]), "changed the role of"
	case "disable":
		err, done = svc.Disable(ctx, id), "disabled"
	case "enable":
		err, done = svc.Enable(ctx, id), "enabled"
	case "revoke":
		err, done = svc.RevokeAll(ctx, id), "ended every session of"
	case "delete":
		err, done = svc.Delete(ctx, id), "deleted"
	}
	if err != nil {
		reasons := map[string]string{"passwd": "not a local account", "role": "unknown role or pending account",
			"enable": "account is not disabled"}
		return failure(cmd, names[0], err, reasons[cmd], svc.MinPasswordLength())
	}
	return say(stdout, "%s %s\n", done, names[0])
}

// parse accepts flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var names []string
	for {
		if fs.Parse(args) != nil {
			// The flag error can quote a value, such as a password given
			// to a boolean flag, so it is never shown.
			return nil, usage("unknown or malformed flag")
		}
		args = fs.Args()
		if len(args) == 0 {
			return names, nil
		}
		names, args = append(names, args[0]), args[1:]
	}
}

func usage(reason string) error {
	return &Error{Reason: reason, Usage: true}
}

func say(w io.Writer, format string, args ...any) error {
	_, err := fmt.Fprintf(w, format, args...)
	return err
}

// failure explains an account error. Pass a username only once it names an
// account: an unknown one may be a password typed in the wrong place.
func failure(cmd, username string, err error, denied string, minPasswordLen int) error {
	reason := "account storage unavailable"
	switch {
	case errors.Is(err, account.ErrConflict):
		reason = "username, email or identity already in use"
	case errors.Is(err, account.ErrPassword):
		reason = fmt.Sprintf("password rejected: use at least %d characters and avoid blocked passwords", minPasswordLen)
	case errors.Is(err, account.ErrDenied) && denied != "":
		reason = denied
	case errors.Is(err, account.ErrDenied):
		reason = "request denied"
	}
	msg := cmd + ": " + reason
	if username != "" {
		msg = fmt.Sprintf("%s %q: %s", cmd, username, reason)
	}
	return &Error{Reason: msg, Err: err}
}

// password reads one line from stdin or a file.
func password(file string, stdin io.Reader) (string, error) {
	src := stdin
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			// The path may be a password typed in the wrong place.
			return "", &Error{Reason: "cannot open password file"}
		}
		defer f.Close()
		src = f
	} else if f, ok := stdin.(*os.File); ok && !devNull(f) {
		if info, err := f.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return "", &Error{Reason: "refusing to read a password from a terminal; pipe it in or use --password-file"}
		}
	}
	if src == nil {
		return "", &Error{Reason: "no standard input"}
	}
	b, err := io.ReadAll(io.LimitReader(src, 4096))
	if err != nil {
		return "", &Error{Reason: "cannot read password"}
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	if line = bytes.TrimSuffix(line, []byte("\r")); len(line) == 0 {
		return "", &Error{Reason: "empty password"}
	}
	return string(line), nil
}

// devNull reports whether f is the null device, which reads as empty.
func devNull(f *os.File) bool {
	info, err := f.Stat()
	null, nullErr := os.Stat(os.DevNull)
	return err == nil && nullErr == nil && os.SameFile(info, null)
}

func list(ctx context.Context, svc *account.Service, stdout io.Writer) error {
	records, err := svc.List(ctx)
	if err != nil {
		return failure("list", "", err, "", svc.MinPasswordLength())
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tROLE\tKIND\tSTATE\tEMAIL")
	for _, r := range records {
		kind, state := "local", "active"
		if r.Issuer != "" {
			kind = "oidc"
		}
		if r.Pending {
			state = "pending"
		}
		if r.Disabled {
			state = "disabled"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Username, r.Role, kind, state, r.Email)
	}
	return tw.Flush()
}
