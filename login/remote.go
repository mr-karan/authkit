package login

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Each discovery, token and UserInfo call has its own transport. The key
// transport is shared and never writes per-request state.
type call struct {
	base    http.RoundTripper
	timeout time.Duration
	keys    bool
	status  int
}

func (p *provider) call(keys bool) *call {
	return &call{base: p.transport, timeout: p.timeout, keys: keys}
}

func (c *call) client() *http.Client {
	return &http.Client{Transport: c, Timeout: c.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type fetchError struct{ status int }

func (fetchError) Error() string { return "provider fetch failed" }

func (c *call) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, fetchError{}
	}
	defer resp.Body.Close()
	if !c.keys {
		c.status = resp.StatusCode
	}
	if c.keys && resp.StatusCode != 200 {
		return nil, fetchError{resp.StatusCode}
	}
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, fetchError{resp.StatusCode}
	}
	if c.keys {
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if json.Unmarshal(b, &doc) != nil || len(doc.Keys) == 0 {
			return nil, fetchError{resp.StatusCode}
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func (p *provider) requestFailure(ctx context.Context, stage string, c *call, err error) *Failure {
	var f *Failure
	var rejection *oauth2.RetrieveError
	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		f = p.fail(Unavailable, stage, "timeout")
	case errors.As(err, &rejection):
		f = p.remoteFailure(stage, rejection.ErrorCode, c.status)
	case c.status == 0 || c.status == 429 || c.status >= 500:
		f = p.fail(Unavailable, stage, "provider_unavailable")
	case stage == "discovery":
		f = p.fail(Misconfigured, stage, "invalid_discovery")
	default:
		f = p.fail(Denied, stage, "invalid_response")
	}
	f.HTTPStatus = c.status
	return f
}

// Preserve the typed key-fetch error before go-oidc formats it as text.
// The request-local result also works when RemoteKeySet coalesces fetches.
type verification struct{ err error }
type verificationKey struct{}
type observedKeys struct{ remote oidc.KeySet }

func (k observedKeys) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	data, err := k.remote.VerifySignature(ctx, raw)
	if v, ok := ctx.Value(verificationKey{}).(*verification); ok {
		v.err = err
	}
	return data, err
}

func (p *provider) exchange(ctx context.Context, s *discoveredState, code string, a Attempt) (Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	call := p.call(false)
	tok, err := s.oauth.Exchange(oidc.ClientContext(ctx, call.client()), code, oauth2.VerifierOption(a.Verifier))
	if err != nil {
		return Identity{}, p.requestFailure(ctx, "exchange", call, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, p.fail(Denied, "exchange", "missing_id_token")
	}
	v := new(verification)
	t, err := s.verifier.Verify(context.WithValue(ctx, verificationKey{}, v), raw)
	if err != nil {
		var fetch fetchError
		switch {
		case ctx.Err() != nil:
			return Identity{}, p.fail(Unavailable, "verify", "timeout")
		case errors.As(v.err, &fetch):
			f := p.fail(Unavailable, "verify", "keys_unavailable")
			f.HTTPStatus = fetch.status
			return Identity{}, f
		case v.err != nil:
			return Identity{}, p.fail(Denied, "verify", "bad_signature")
		default:
			return Identity{}, p.fail(Denied, "verify", "invalid_token")
		}
	}
	if t.Issuer != p.Issuer ||
		t.Subject == "" ||
		t.IssuedAt.IsZero() ||
		t.IssuedAt.After(p.clock().Add(time.Minute)) ||
		!t.IssuedAt.Before(t.Expiry) {
		return Identity{}, p.fail(Denied, "verify", "invalid_claims")
	}
	if a.Nonce == "" || subtle.ConstantTimeCompare([]byte(a.Nonce), []byte(t.Nonce)) != 1 {
		return Identity{}, p.fail(Denied, "verify", "nonce_invalid")
	}
	if refused := p.refusedAudiences(t.Audience); refused != nil {
		f := p.fail(Denied, "verify", "audience_invalid")
		f.Audiences = refused
		return Identity{}, f
	}
	var claims map[string]json.RawMessage
	if t.Claims(&claims) != nil {
		return Identity{}, p.fail(Denied, "verify", "invalid_claims")
	}
	var party string
	if azp, ok := claims["azp"]; ok || len(t.Audience) > 1 {
		if json.Unmarshal(azp, &party) != nil || party != p.ClientID {
			return Identity{}, p.fail(Denied, "verify", "party_invalid")
		}
	}
	return p.identity(ctx, s, t.Subject, claims, tok)
}

const maxAudiences, maxAudienceBytes = 5, 128

func (p *provider) refusedAudiences(auds []string) []string {
	var refused []string
	for _, aud := range auds {
		if aud == p.ClientID || slices.Contains(p.TrustedAudiences, aud) {
			continue
		}
		aud = strings.Map(printable, aud)
		if len(aud) > maxAudienceBytes {
			aud = strings.ToValidUTF8(aud[:maxAudienceBytes], "")
		}
		refused = append(refused, strings.Clone(aud))
		if len(refused) == maxAudiences {
			break
		}
	}
	return refused
}

func printable(r rune) rune {
	if unicode.IsPrint(r) {
		return r
	}
	return '\uFFFD'
}
