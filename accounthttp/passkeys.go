package accounthttp

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"

	"github.com/mr-karan/authkit/account"
)

// PasskeyHandler serves just the protected passkey endpoints at
// Accounts.BasePath()+"/passkeys" and its children. Routes includes them
// automatically. Mount without stripping the prefix.
func (s *Web) PasskeyHandler() (http.Handler, error) {
	if !s.accounts.PasskeysEnabled() {
		return nil, errors.New("accounthttp: passkeys disabled")
	}
	mux := http.NewServeMux()
	s.mountPasskeys(mux)
	return s.Protect(mux), nil
}

func (s *Web) mountPasskeys(mux *http.ServeMux) {
	base := s.accounts.BasePath() + "/passkeys"
	route := func(method, path string, fields ...string) {
		mux.HandleFunc(method+" "+base+path, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" {
				http.Error(w, "Invalid request", 400)
				return
			}
			allowed, retry, err := s.allow(r, "passkeys:"+method+path, s.limits.FormPerClient)
			if err != nil {
				http.Error(w, "Service unavailable", 503)
				return
			}
			if !allowed {
				w.Header().Set("Retry-After", retryHeader(retry))
				http.Error(w, "Try again later", 429)
				return
			}
			var body passkeyRequest
			if method != "GET" && !body.read(w, r, fields) {
				http.Error(w, "Invalid request", 400)
				return
			}
			var result any
			switch method + path {
			case "GET":
				result, err = s.accounts.ListPasskeys(r)
			case "POST/register/begin":
				result, err = s.accounts.BeginPasskeyRegistration(w, r)
			case "POST/register/finish":
				err = s.accounts.FinishPasskeyRegistration(r, body.name, body.credential)
			case "POST/login/begin":
				result, err = s.accounts.BeginPasskeyLogin(w, r)
			case "POST/login/finish":
				err = s.accounts.FinishPasskeyLogin(w, r, body.credential)
			case "PATCH":
				err = s.accounts.RenamePasskey(r, body.id, body.name)
			case "DELETE":
				err = s.accounts.DeletePasskey(r, body.id)
			}
			if err != nil {
				if errors.Is(err, account.ErrFreshSignInRequired) {
					http.Error(w, "Sign in again to add a passkey", http.StatusUnauthorized)
					return
				}
				if errors.Is(err, account.ErrConflict) {
					http.Error(w, "Credential already registered", 409)
					return
				}
				status, message := s.refusal(err)
				http.Error(w, message, status)
				return
			}
			if result == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(result)
		})
	}
	route("GET", "")
	route("PATCH", "", "id", "name")
	route("DELETE", "", "id")
	route("POST", "/register/begin")
	route("POST", "/register/finish", "name", "credential")
	route("POST", "/login/begin")
	route("POST", "/login/finish", "credential")
}

type passkeyRequest struct {
	id, name   string
	credential json.RawMessage
}

// Accept exactly the named fields once, leaving WebAuthn parsing upstream.
func (p *passkeyRequest) read(w http.ResponseWriter, r *http.Request, fields []string) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] || !slices.Contains(fields, key) {
			return false
		}
		seen[key] = true
		switch key {
		case "id":
			if d.Decode(&p.id) != nil || p.id == "" {
				return false
			}
		case "name":
			if d.Decode(&p.name) != nil || p.name == "" {
				return false
			}
		case "credential":
			if d.Decode(&p.credential) != nil || p.credential[0] != '{' {
				return false
			}
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || len(seen) != len(fields) {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}
