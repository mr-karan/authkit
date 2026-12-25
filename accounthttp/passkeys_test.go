package accounthttp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/store/memory"
)

func mustPass(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A disposable ES256 authenticator. Sign real assertions over the exact
// browser client data and exercise upstream verification without hardware.
type authenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle string
}

func (a authenticator) response(t *testing.T, challenge, origin string, register bool, count uint32, flags byte) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	kind := "webauthn.get"
	if register {
		kind = "webauthn.create"
		flags |= 0x40
	}
	client, err := json.Marshal(map[string]string{"challenge": challenge, "type": kind, "origin": origin})
	mustPass(t, err)
	rp := sha256.Sum256([]byte("app.example"))
	data := binary.BigEndian.AppendUint32(append(rp[:], flags), count)
	response := map[string]string{"clientDataJSON": enc(client)}
	body := map[string]any{"credential": map[string]any{"type": "public-key", "id": enc(a.id), "rawId": enc(a.id), "response": response}}
	if register {
		body["name"] = "Phone"
		pub, err := a.key.PublicKey.Bytes()
		mustPass(t, err)
		cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
		mustPass(t, err)
		data = append(data, make([]byte, 16)...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(a.id)))
		data = append(append(data, a.id...), cose...)
		attestation, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
		mustPass(t, err)
		response["attestationObject"] = enc(attestation)
	} else {
		h := sha256.Sum256(client)
		sum := sha256.Sum256(append(data, h[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, a.key, sum[:])
		mustPass(t, err)
		response["signature"] = enc(sig)
		response["authenticatorData"] = enc(data)
		response["userHandle"] = a.handle
	}
	out, err := json.Marshal(body)
	mustPass(t, err)
	return string(out)
}

func TestPasskeyLifecycle(t *testing.T) {
	for _, custom := range []bool{false, true} {
		name := "routes"
		if custom {
			name = "standalone-split"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			var events []account.Event
			store := memory.NewAccounts()
			hasher, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1})
			mustPass(t, err)
			cfg := account.Config{Origin: testOrigin, BasePath: "/custom", Store: store, CookieName: "app", Passwords: true, Hasher: hasher,
				Passkeys: &account.PasskeyConfig{DisplayName: "Example"}, Now: func() time.Time { return now },
				OnEvent: func(_ context.Context, e account.Event) { events = append(events, e) }}
			if custom {
				cfg.Sessions = memory.NewSessions()
			}
			svc, err := account.New(cfg)
			mustPass(t, err)
			pw := rand.Text()
			uid, err := svc.CreateLocal(t.Context(), "member", "member@example.org", "", pw)
			mustPass(t, err)
			login := func() *http.Cookie {
				rec := httptest.NewRecorder()
				mustPass(t, svc.SignInPassword(rec, httptest.NewRequest("POST", testOrigin, nil), "member", pw))
				return rec.Result().Cookies()[0]
			}
			session := login()
			web, err := accounthttp.New(accounthttp.Config{Accounts: svc})
			mustPass(t, err)
			h := web.Routes()
			if custom {
				h, err = web.PasskeyHandler()
				mustPass(t, err)
			}
			call := func(method, path, body string, status int, cookies ...*http.Cookie) *http.Response {
				t.Helper()
				r := httptest.NewRequest(method, testOrigin+"/custom/passkeys"+path, strings.NewReader(body))
				r.Header.Set("Origin", testOrigin)
				r.Header.Set("Content-Type", "application/json")
				for _, c := range cookies {
					r.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Location") != "" {
					t.Fatalf("%s %s returned %d, want %d", method, path, rec.Code, status)
				}
				if status >= 400 && len(rec.Result().Cookies()) != 0 {
					t.Fatal("cookie issued on rejection")
				}
				return rec.Result()
			}
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			mustPass(t, err)
			a := authenticator{key: key, id: []byte(rand.Text())}
			begin := func(path string, cookies ...*http.Cookie) (string, *http.Cookie) {
				t.Helper()
				res := call("POST", path+"/begin", "{}", 200, cookies...)
				var opts struct {
					PublicKey struct {
						Challenge, UserVerification string
						User                        struct{ ID string }
						AuthenticatorSelection      struct{ ResidentKey, UserVerification string }
					}
				}
				mustPass(t, json.NewDecoder(res.Body).Decode(&opts))
				o := opts.PublicKey
				if path == "/register" {
					if o.AuthenticatorSelection.ResidentKey != "required" || o.AuthenticatorSelection.UserVerification != "required" || o.User.ID == "" {
						t.Fatal("registration options")
					}
					a.handle = o.User.ID
				} else if o.UserVerification != "required" {
					t.Fatal("login options")
				}
				if len(res.Cookies()) != 1 || !res.Cookies()[0].Secure || !res.Cookies()[0].HttpOnly || o.Challenge == "" {
					t.Fatal("insecure begin")
				}
				return o.Challenge, res.Cookies()[0]
			}
			call("POST", "/register/begin", "{}", 401)
			now = now.Add(10*time.Minute + time.Second)
			stale := call("POST", "/register/begin", "{}", 401, session)
			msg, err := io.ReadAll(stale.Body)
			mustPass(t, err)
			if !strings.Contains(string(msg), "Sign in again") {
				t.Fatal("missing fresh sign-in instruction")
			}
			call("GET", "", "", 200, session)
			session = login()
			challenge, c := begin("/register", session)
			registration := a.response(t, challenge, testOrigin, true, 0, 5)
			call("POST", "/register/finish", registration, 401, login(), c)
			call("POST", "/register/finish", registration, 204, session, c)
			call("POST", "/register/finish", registration, 401, session, c)
			id := base64.RawURLEncoding.EncodeToString(a.id)
			call("PATCH", "", `{"id":"`+id+`","name":"Laptop"}`, 204, session)
			res := call("GET", "", "", 200, session)
			var list []account.Passkey
			d := json.NewDecoder(res.Body)
			d.DisallowUnknownFields()
			mustPass(t, d.Decode(&list))
			if len(list) != 1 || list[0].ID != id || list[0].Name != "Laptop" {
				t.Fatal("wrong list")
			}
			challenge, c = begin("/login")
			assertion := a.response(t, challenge, testOrigin, false, 1, 5)
			call("POST", "/login/finish", assertion, 401)
			call("POST", "/login/finish", assertion, 401, c, c)
			res = call("POST", "/login/finish", assertion, 204, c, session)
			if len(res.Cookies()) != 1 || res.Cookies()[0].Name != session.Name || res.Cookies()[0].Value == session.Value {
				t.Fatal("session did not rotate")
			}
			call("GET", "", "", 401, session)
			session = res.Cookies()[0]
			call("GET", "", "", 200, session)
			call("POST", "/login/finish", assertion, 401, c)
			challenge, c = begin("/login")
			call("POST", "/login/finish", a.response(t, challenge, testOrigin, false, 1, 5), 401, c)
			if e := events[len(events)-1]; e.Kind != account.EventLoginFailed || e.Reason != account.ReasonCloneWarning || e.UserID != uid {
				t.Fatal("missing clone signal")
			}
			for _, bad := range []string{"origin", "handle", "verification", "signature", "expiry"} {
				challenge, c = begin("/login")
				signer, origin, flags := a, testOrigin, byte(5)
				switch bad {
				case "origin":
					origin = "https://elsewhere.example"
				case "handle":
					signer.handle = base64.RawURLEncoding.EncodeToString([]byte("different"))
				case "verification":
					flags = 1
				case "signature":
					signer.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					mustPass(t, err)
				case "expiry":
					now = now.Add(5 * time.Minute)
				}
				call("POST", "/login/finish", signer.response(t, challenge, origin, false, 2, flags), 401, c)
				call("POST", "/login/finish", a.response(t, challenge, testOrigin, false, 2, 5), 401, c)
			}
			// A valid assertion cannot sign in a disabled account.
			challenge, c = begin("/login")
			mustPass(t, svc.Disable(t.Context(), uid))
			call("POST", "/login/finish", a.response(t, challenge, testOrigin, false, 2, 5), 401, c)
			mustPass(t, svc.Enable(t.Context(), uid))
			session = login()
			cfg.Passwords = false
			only, err := account.New(cfg)
			mustPass(t, err)
			r := httptest.NewRequest("DELETE", testOrigin, nil)
			r.AddCookie(session)
			if err := only.DeletePasskey(r, id); !errors.Is(err, account.ErrDenied) {
				t.Fatalf("last credential: %v", err)
			}
			if _, err := only.Authenticate(r); err != nil {
				t.Fatal(err)
			}
			call("DELETE", "", `{"id":"`+id+`"}`, 204, session)
			challenge, c = begin("/login")
			call("POST", "/login/finish", a.response(t, challenge, testOrigin, false, 2, 5), 401, c)
			success := 0
			for _, e := range events {
				if e.Kind == account.EventLogin && e.Method == "passkey" && e.UserID == uid {
					success++
				}
			}
			if success != 1 {
				t.Fatalf("successful passkey sessions = %d", success)
			}
		})
	}
}

func TestPasskeyRouteProtection(t *testing.T) {
	cfg := account.Config{Origin: testOrigin, Store: memory.NewAccounts(), CookieName: "app"}
	svc, err := account.New(cfg)
	mustPass(t, err)
	web, err := accounthttp.New(accounthttp.Config{Accounts: svc})
	mustPass(t, err)
	if _, err = web.PasskeyHandler(); err == nil {
		t.Fatal("enabled by default")
	}
	cfg.Passkeys = &account.PasskeyConfig{DisplayName: "Example"}
	svc, err = account.New(cfg)
	mustPass(t, err)
	web, err = accounthttp.New(accounthttp.Config{Accounts: svc, Limits: accounthttp.RateLimits{FormPerClient: 2}})
	mustPass(t, err)
	standalone, err := web.PasskeyHandler()
	mustPass(t, err)
	for _, h := range []http.Handler{web.Routes(), standalone} {
		r := httptest.NewRequest("POST", testOrigin+"/auth/passkeys/login/begin", strings.NewReader("{}"))
		r.Header.Set("Origin", "https://other.example")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 403 {
			t.Fatal("foreign origin accepted")
		}
	}
	for i, status := range []int{400, 200, 429} {
		body := "{}"
		if i == 0 {
			body = `{"extra":true}`
		}
		r := httptest.NewRequest("POST", testOrigin+"/auth/passkeys/login/begin", strings.NewReader(body))
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		web.Routes().ServeHTTP(rec, r)
		if rec.Code != status || status == 429 && rec.Header().Get("Retry-After") == "" {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
}

func TestPasskeyConfigAndOIDC(t *testing.T) {
	cfg := account.Config{Origin: testOrigin, Store: memory.NewAccounts(), CookieName: "app", Passkeys: &account.PasskeyConfig{}}
	if _, err := account.New(cfg); err == nil {
		t.Fatal("missing display name")
	}
	cfg.Passkeys.DisplayName = "Demo"
	cfg.Origin = "http://localhost:8090"
	cfg.Development = true
	dev, err := account.New(cfg)
	mustPass(t, err)
	opts, err := dev.BeginPasskeyLogin(httptest.NewRecorder(), httptest.NewRequest("POST", cfg.Origin, nil))
	mustPass(t, err)
	if opts.Response.RelyingPartyID != "localhost" {
		t.Fatal("wrong RP ID")
	}
	cfg.Origin = testOrigin
	cfg.Development = false
	svc, err := account.New(cfg)
	mustPass(t, err)
	id := login.Identity{Issuer: "https://issuer.example", Subject: "demo"}
	mustPass(t, svc.ProvisionOIDC(t.Context(), "sam", "", "", id.ExternalID()))
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", testOrigin, nil)
	mustPass(t, svc.SignInOIDC(w, r, id))
	r.AddCookie(w.Result().Cookies()[0])
	if _, err := svc.BeginPasskeyRegistration(httptest.NewRecorder(), r); !errors.Is(err, account.ErrDenied) {
		t.Fatal("OIDC enrollment permitted by default")
	}
	cfg.Passkeys.AllowOIDC = true
	allowed, err := account.New(cfg)
	mustPass(t, err)
	start := httptest.NewRecorder()
	registration, err := allowed.BeginPasskeyRegistration(start, r)
	mustPass(t, err)
	r.AddCookie(start.Result().Cookies()[0])
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustPass(t, err)
	var optsJSON struct {
		PublicKey struct {
			Challenge string
			User      struct{ ID string }
		}
	}
	raw, err := json.Marshal(registration)
	mustPass(t, err)
	mustPass(t, json.Unmarshal(raw, &optsJSON))
	a := authenticator{key: key, id: []byte(rand.Text()), handle: optsJSON.PublicKey.User.ID}
	credential := func(body string) []byte {
		var response struct{ Credential json.RawMessage }
		mustPass(t, json.Unmarshal([]byte(body), &response))
		return response.Credential
	}
	mustPass(t, allowed.FinishPasskeyRegistration(r, "Laptop", credential(a.response(t, optsJSON.PublicKey.Challenge, testOrigin, true, 0, 5))))
	// A synced authenticator can consistently report zero. The account must
	// still be eligible under the policy in force at assertion time.
	for _, service := range []*account.Service{allowed, allowed, svc} {
		start = httptest.NewRecorder()
		r = httptest.NewRequest("POST", testOrigin, nil)
		options, err := service.BeginPasskeyLogin(start, r)
		mustPass(t, err)
		r.AddCookie(start.Result().Cookies()[0])
		assertion := a.response(t, base64.RawURLEncoding.EncodeToString(options.Response.Challenge), testOrigin, false, 0, 5)
		w = httptest.NewRecorder()
		err = service.FinishPasskeyLogin(w, r, credential(assertion))
		if service == svc {
			if !errors.Is(err, account.ErrDenied) || len(w.Result().Cookies()) != 0 {
				t.Fatal("OIDC opt-out ignored")
			}
		} else {
			mustPass(t, err)
		}
	}
}
