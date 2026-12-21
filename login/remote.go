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
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, context.DeadlineExceeded
	}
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
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, context.DeadlineExceeded
	}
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

func timeoutCause(ctx context.Context, errs ...error) error {
	if cause := ctx.Err(); cause != nil {
		return cause
	}
	for _, err := range errs {
		if errors.Is(err, context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
	}
	return nil
}

func (p *provider) requestFailure(ctx context.Context, stage Stage, c *call, err error) *Failure {
	var f *Failure
	var rejection *oauth2.RetrieveError
	cause := timeoutCause(ctx, err)
	switch {
	case cause != nil:
		f = p.fail(Unavailable, stage, ReasonTimeout)
		f.cause = cause
	case errors.As(err, &rejection):
		f = p.remoteFailure(stage, rejection.ErrorCode, c.status)
	case c.status == 0 || c.status == 429 || c.status >= 500:
		f = p.fail(Unavailable, stage, ReasonProviderUnavailable)
	case stage == StageDiscovery:
		f = p.fail(Misconfigured, stage, ReasonInvalidDiscovery)
	default:
		f = p.fail(Denied, stage, ReasonInvalidResponse)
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
		return Identity{}, p.requestFailure(ctx, StageExchange, call, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, p.fail(Denied, StageExchange, ReasonMissingIDToken)
	}
	v := new(verification)
	t, err := s.verifier.Verify(context.WithValue(ctx, verificationKey{}, v), raw)
	if err != nil {
		var fetch fetchError
		cause := timeoutCause(ctx, err, v.err)
		switch {
		case cause != nil:
			f := p.fail(Unavailable, StageVerify, ReasonTimeout)
			f.cause = cause
			return Identity{}, f
		case errors.As(v.err, &fetch):
			f := p.fail(Unavailable, StageVerify, ReasonKeysUnavailable)
			f.HTTPStatus = fetch.status
			return Identity{}, f
		case v.err != nil:
			return Identity{}, p.fail(Denied, StageVerify, ReasonBadSignature)
		default:
			return Identity{}, p.fail(Denied, StageVerify, ReasonInvalidToken)
		}
	}
	if t.Issuer != p.Issuer ||
		t.Subject == "" ||
		t.IssuedAt.IsZero() ||
		t.IssuedAt.After(p.clock().Add(time.Minute)) ||
		!t.IssuedAt.Before(t.Expiry) {
		return Identity{}, p.fail(Denied, StageVerify, ReasonInvalidClaims)
	}
	if a.Nonce == "" || subtle.ConstantTimeCompare([]byte(a.Nonce), []byte(t.Nonce)) != 1 {
		return Identity{}, p.fail(Denied, StageVerify, ReasonNonceInvalid)
	}
	if refused := p.refusedAudiences(t.Audience); refused != nil {
		f := p.fail(Denied, StageVerify, ReasonAudienceInvalid)
		f.Audiences = refused
		return Identity{}, f
	}
	var claims map[string]json.RawMessage
	if t.Claims(&claims) != nil {
		return Identity{}, p.fail(Denied, StageVerify, ReasonInvalidClaims)
	}
	var party string
	if azp, ok := claims["azp"]; ok || len(t.Audience) > 1 {
		if json.Unmarshal(azp, &party) != nil || party != p.ClientID {
			return Identity{}, p.fail(Denied, StageVerify, ReasonPartyInvalid)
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
