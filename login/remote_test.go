package login_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mr-karan/authkit/attempt"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/logintest"
)

func TestRemoteFailures(t *testing.T) {
	i := logintest.New(t)
	i.Provider.UserInfo = login.WhenEmailMissing
	for _, tc := range []struct {
		path   string
		code   int
		kind   login.Kind
		reason string
	}{
		{"/.well-known/openid-configuration", 503, login.Unavailable, "provider_unavailable"},
		{"/keys", 503, login.Unavailable, "keys_unavailable"},
		{"/token", 400, login.Denied, "provider_rejected"},
		{"/token", 502, login.Unavailable, "provider_unavailable"},
		{"/userinfo", 401, login.Denied, "invalid_response"},
		{"/userinfo", 503, login.Unavailable, "provider_unavailable"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			cfg := i.Config()
			base := cfg.Transport
			cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == tc.path {
					if r.Body != nil {
						r.Body.Close()
					}
					return &http.Response{StatusCode: tc.code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"private","error_description":"private"}`))}, nil
				}
				return base.RoundTrip(r)
			})
			m, _ := attempt.NewMemory(2)
			c, err := login.New(t.Context(), cfg, m)
			if err == nil {
				_, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
			}
			failure(t, err, tc.kind, tc.reason)
			var f *login.Failure
			if !errors.As(err, &f) || f.HTTPStatus != tc.code || f.OAuthCode != "" || strings.Contains(err.Error(), "private") {
				t.Fatal("wrong failure metadata")
			}
		})
	}
}

func TestBadSignature(t *testing.T) {
	i := logintest.New(t)
	foreign := logintest.New(t)
	cfg := i.Config()
	base := cfg.Transport
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/keys" {
			return foreign.Server.Client().Get(foreign.Server.URL + "/keys")
		}
		return base.RoundTrip(r)
	})
	c := newClient(t, cfg)
	_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
	failure(t, err, login.Denied, "bad_signature")
}

func TestTimeout(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.Timeout = 25 * time.Millisecond
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	m, _ := attempt.NewMemory(1)
	_, err := login.New(context.Background(), cfg, m)
	failure(t, err, login.Unavailable, "timeout")
}

func TestChangedRegistration(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	m, _ := attempt.NewMemory(1)
	a, err := login.New(t.Context(), cfg, m)
	if err != nil {
		t.Fatal(err)
	}
	r := begin(t, a, i, nil)
	cfg.Providers[0].ClientID = "another"
	b, err := login.New(t.Context(), cfg, m)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = b.Finish(t.Context(), "test", r)
	failure(t, err, login.Denied, "config_changed")
	if i.Exchanges() != 0 {
		t.Fatal("exchanged despite registration change")
	}
}

func TestUserInfoClaimsRequiresEndpoint(t *testing.T) {
	i := logintest.New(t)
	i.Provider.UserInfoClaims = []string{"groups"}
	cfg := i.Config()
	base := cfg.Transport
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		if err != nil || r.URL.Path != "/.well-known/openid-configuration" {
			return resp, err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		delete(doc, "userinfo_endpoint")
		out, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		resp.Body = io.NopCloser(bytes.NewReader(out))
		return resp, nil
	})
	m, _ := attempt.NewMemory(1)
	_, err := login.New(t.Context(), cfg, m)
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Misconfigured || f.Field != "UserInfoEndpoint" {
		t.Fatalf("got %v, want Misconfigured UserInfoEndpoint", err)
	}
}
