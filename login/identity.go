package login

import (
	"bytes"
	"context"
	"encoding/json"
	"net/mail"
	"regexp"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// UserInfoMode controls lookup of a matching profile after token verification.
type UserInfoMode uint8

const (
	UserInfoOff UserInfoMode = iota
	WhenEmailMissing
	WhenEmailOrVerificationMissing
	// UserInfoBestEffort behaves like WhenEmailOrVerificationMissing, except
	// that a missing or mismatched email in UserInfo does not fail the login:
	//   - If the ID token has no email and UserInfo omits it (or sends null or
	//     blank), Identity.Email stays empty with Source("email") == Missing.
	//   - If the ID token has an email without email_verified and UserInfo
	//     omits or returns a different email, the ID token's email is kept
	//     unverified (EmailVerified == nil, Source("email") == IDToken).
	// Transport failures, timeouts, non-2xx responses, subject mismatches,
	// malformed JSON or profile field types, and UserInfoClaims overages still
	// fail with the same Unavailable or Denied errors as the strict modes.
	UserInfoBestEffort
)

// Source records the origin of a selected claim.
type Source uint8

const (
	Missing Source = iota
	IDToken
	UserInfo
)

// ExternalID is the stable, case-sensitive key for an external account.
type ExternalID struct{ Issuer, Subject string }

// Identity contains the verified subject and optional profile fields. Only
// requested TokenClaims and UserInfoClaims are available through RawClaim.
// Use the Token methods when a signed ID token claim is required.
// EmailVerified is nil if absent.
type Identity struct {
	Provider, Issuer, Subject string
	Email, Name, Picture      string
	EmailVerified             *bool
	claims                    map[string]json.RawMessage
	sources                   map[string]Source
}

// ExternalID returns the exact issuer and subject.
func (id Identity) ExternalID() ExternalID { return ExternalID{id.Issuer, id.Subject} }

// Source reports the origin of a claim by its wire name, such as email_verified.
func (id Identity) Source(field string) Source { return id.sources[field] }

// RawClaim returns a copy of the selected JSON claim and its source.
// For missing or null claims it returns nil, Missing, false.
func (id Identity) RawClaim(name string) (json.RawMessage, Source, bool) {
	src, raw := id.Source(name), id.claims[name]
	if src == Missing || isJSONNull(raw) {
		return nil, Missing, false
	}
	return bytes.Clone(raw), src, true
}

// ClaimString reads a nonempty string from a selected ID token or UserInfo claim.
func (id Identity) ClaimString(name string) (string, bool) {
	if id.Source(name) == Missing {
		return "", false
	}
	var v string
	if json.Unmarshal(id.claims[name], &v) != nil || v == "" {
		return "", false
	}
	return v, true
}

// TokenString reads a nonempty string from the selected ID token claims.
// Claims sourced from UserInfo never satisfy TokenString.
func (id Identity) TokenString(name string) (string, bool) {
	if id.Source(name) != IDToken {
		return "", false
	}
	return id.ClaimString(name)
}

func parseStrings(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var elems []*string
	if json.Unmarshal(raw, &elems) != nil || elems == nil {
		return nil, false
	}
	out := make([]string, len(elems))
	for i, elem := range elems {
		if elem == nil || *elem == "" {
			return nil, false
		}
		out[i] = *elem
	}
	return out, true
}

// ClaimStrings reads an array of nonempty strings from a selected ID token or
// UserInfo claim. An empty JSON array returns an empty slice and true; missing,
// null, non-array, or malformed values return nil and false.
func (id Identity) ClaimStrings(name string) ([]string, bool) {
	if id.Source(name) == Missing {
		return nil, false
	}
	return parseStrings(id.claims[name])
}

// TokenStrings reads an array of nonempty strings from the selected ID token
// claims. An empty JSON array returns an empty slice and true; missing, null,
// non-array, UserInfo-sourced, or malformed values return nil and false.
func (id Identity) TokenStrings(name string) ([]string, bool) {
	if id.Source(name) != IDToken {
		return nil, false
	}
	return id.ClaimStrings(name)
}

// Claim unmarshals a selected ID token or UserInfo claim into T.
// Missing, null, or malformed values return the zero value and false.
// Unlike ClaimString and ClaimStrings, any non-null JSON value that decodes
// into T (including empty strings or slices) returns true.
func Claim[T any](id Identity, name string) (T, bool) {
	var zero T
	raw, _, ok := id.RawClaim(name)
	if !ok {
		return zero, false
	}
	var out T
	if json.Unmarshal(raw, &out) != nil {
		return zero, false
	}
	return out, true
}

// TokenClaim unmarshals a selected signed ID token claim into T.
// UserInfo-sourced, missing, null, or malformed values return the zero value
// and false. Unlike TokenString and TokenStrings, any non-null JSON value
// that decodes into T (including empty strings or slices) returns true.
func TokenClaim[T any](id Identity, name string) (T, bool) {
	var zero T
	if id.Source(name) != IDToken {
		return zero, false
	}
	return Claim[T](id, name)
}

// ClaimKeys reads the member names of a JSON object from a selected ID token
// or UserInfo claim, for providers that send groups or roles as an object
// keyed by name. It returns each name once, sorted, and discards the values.
// If any value is JSON null or false, it returns nil and false for the whole
// claim. Every other value keeps its name, including the string "false". An
// empty object returns an empty slice and true. A missing, null, or
// non-object claim, or an object with an empty name, returns nil and false.
// Names are compared after JSON decoding, without case folding, Unicode
// normalization, or trimming; invalid UTF-8 decodes to U+FFFD. If the
// provider puts a scope or a deny flag in a value, use Claim to inspect
// the values. Use TokenKeys to require a signed ID token claim.
func (id Identity) ClaimKeys(name string) ([]string, bool) {
	raw := id.claims[name]
	if id.Source(name) == Missing || !json.Valid(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, _ := dec.Token(); t != json.Delim('{') {
		return nil, false
	}
	keys := []string{}
	for dec.More() {
		t, _ := dec.Token()
		key, _ := t.(string)
		var value json.RawMessage
		if key == "" || dec.Decode(&value) != nil || string(value) == "null" || string(value) == "false" {
			return nil, false
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return slices.Compact(keys), true
}

// TokenKeys is like ClaimKeys but rejects claims sourced from UserInfo.
func (id Identity) TokenKeys(name string) ([]string, bool) {
	if id.Source(name) != IDToken {
		return nil, false
	}
	return id.ClaimKeys(name)
}

var domainLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func emailDomain(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok ||
		local == "" ||
		len(domain) > 253 ||
		strings.IndexFunc(email, spaceOrControl) >= 0 {
		return ""
	}
	for label := range strings.SplitSeq(domain, ".") {
		if !domainLabel.MatchString(label) {
			return ""
		}
	}
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || a.Name != "" {
		return ""
	}
	return strings.ToLower(domain)
}

// VerifiedEmail requires an explicitly verified bare address. It does not
// establish membership in an organization.
func (id Identity) VerifiedEmail() (string, bool) {
	if id.EmailVerified == nil ||
		!*id.EmailVerified ||
		emailDomain(id.Email) == "" ||
		id.Source("email") == Missing ||
		id.Source("email") != id.Source("email_verified") {
		return "", false
	}
	return id.Email, true
}

// DomainIn matches a bare address against exact DNS domains. An empty list
// matches nothing. It never interprets wildcards or accepts subdomains implicitly.
func DomainIn(email string, domains []string) bool {
	d := emailDomain(email)
	if d == "" {
		return false
	}
	for _, allowed := range domains {
		if strings.ToLower(strings.TrimSpace(allowed)) == d {
			return true
		}
	}
	return false
}

func (p *provider) profile(id *Identity, claims map[string]json.RawMessage, source Source) bool {
	for name, target := range map[string]*string{"email": &id.Email, "name": &id.Name, "picture": &id.Picture} {
		if source == UserInfo && name != "email" && *target != "" {
			continue
		}
		raw := claims[name]
		if raw == nil || string(raw) == "null" {
			continue
		}
		if json.Unmarshal(raw, target) != nil {
			return false
		}
		id.sources[name] = source
	}
	delete(id.sources, "email_verified")
	id.EmailVerified = nil
	raw := claims["email_verified"]
	if raw == nil || string(raw) == "null" {
		return true
	}
	if p.AllowStringEmailVerified && (string(raw) == `"true"` || string(raw) == `"false"`) {
		raw = raw[1 : len(raw)-1]
	}
	if json.Unmarshal(raw, &id.EmailVerified) != nil {
		return false
	}
	id.sources["email_verified"] = source
	return true
}

func isJSONNull(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) == 0 || string(b) == "null"
}

func externalizedClaims(claims map[string]json.RawMessage, requested []string) (fields []string, unnamed, malformed bool) {
	if len(requested) == 0 {
		return nil, false, false
	}
	rawNames := claims["_claim_names"]
	if !isJSONNull(rawNames) {
		var names map[string]json.RawMessage
		if json.Unmarshal(rawNames, &names) != nil {
			return nil, false, true
		}
		for _, name := range requested {
			if v, ok := names[name]; ok && !isJSONNull(v) {
				fields = append(fields, name)
			}
		}
		return fields, false, false
	}
	rawSources := claims["_claim_sources"]
	if !isJSONNull(rawSources) {
		var sources map[string]json.RawMessage
		if json.Unmarshal(rawSources, &sources) != nil {
			return nil, false, true
		}
		if len(sources) > 0 {
			for _, name := range requested {
				if isJSONNull(claims[name]) {
					return nil, true, false
				}
			}
		}
	}
	return nil, false, false
}

func (p *provider) overageFailure(stage Stage, field string) *Failure {
	f := p.fail(Denied, stage, ReasonClaimOverage)
	f.Field = field
	return f
}

func (p *provider) identity(ctx context.Context, s *discoveredState, sub string, claims map[string]json.RawMessage, tok *oauth2.Token) (Identity, error) {
	id := Identity{
		Provider: p.Key,
		Issuer:   p.Issuer,
		Subject:  sub,
		claims:   make(map[string]json.RawMessage),
		sources:  map[string]Source{"iss": IDToken, "sub": IDToken},
	}
	tokenOverage, unnamedOverage, malformed := externalizedClaims(claims, p.TokenClaims)
	if malformed {
		return Identity{}, p.fail(Denied, StageVerify, ReasonInvalidClaims)
	}
	if unnamedOverage {
		return Identity{}, p.overageFailure(StageVerify, "")
	}
	for _, name := range tokenOverage {
		if !slices.Contains(p.UserInfoClaims, name) {
			return Identity{}, p.overageFailure(StageVerify, name)
		}
	}
	for _, name := range p.TokenClaims {
		if slices.Contains(tokenOverage, name) {
			continue
		}
		if raw := claims[name]; raw != nil && string(raw) != "null" {
			id.claims[name] = raw
			id.sources[name] = IDToken
		}
	}
	if !p.profile(&id, claims, IDToken) {
		return Identity{}, p.fail(Denied, StageVerify, ReasonInvalidProfile)
	}
	missing := strings.TrimSpace(id.Email) == ""
	explicitFalse := id.EmailVerified != nil && !*id.EmailVerified
	missingFlag := id.EmailVerified == nil && (p.UserInfo == WhenEmailOrVerificationMissing || p.UserInfo == UserInfoBestEffort)
	needEmail := p.UserInfo != UserInfoOff && !explicitFalse && (missing || missingFlag)
	needClaims := false
	for _, name := range p.UserInfoClaims {
		if id.sources[name] == Missing {
			needClaims = true
			break
		}
	}
	if !needEmail && !needClaims {
		return id, nil
	}
	call := p.call(false)
	info, err := s.provider.UserInfo(oidc.ClientContext(ctx, call.client()), oauth2.StaticTokenSource(tok))
	if err != nil {
		return Identity{}, p.requestFailure(ctx, StageUserInfo, call, err)
	}
	if info.Subject != sub {
		return Identity{}, p.fail(Denied, StageUserInfo, ReasonSubjectMismatch)
	}
	var fields map[string]json.RawMessage
	if info.Claims(&fields) != nil {
		return Identity{}, p.fail(Denied, StageUserInfo, ReasonInvalidProfile)
	}
	if needEmail {
		old, oldSource := id.Email, id.sources["email"]
		// UserInfo must supply the whole email pair. Never inherit either half.
		id.Email = ""
		delete(id.sources, "email")
		if !p.profile(&id, fields, UserInfo) {
			return Identity{}, p.fail(Denied, StageUserInfo, ReasonInvalidProfile)
		}
		if strings.TrimSpace(id.Email) == "" || !missing && old != id.Email {
			if p.UserInfo != UserInfoBestEffort {
				return Identity{}, p.fail(Denied, StageUserInfo, ReasonInvalidProfile)
			}
			id.EmailVerified = nil
			delete(id.sources, "email_verified")
			if missing {
				id.Email = ""
				delete(id.sources, "email")
			} else {
				id.Email = old
				id.sources["email"] = oldSource
			}
		}
	}
	for _, name := range []string{"email", "email_verified", "name", "picture"} {
		if id.sources[name] != IDToken {
			delete(id.claims, name)
		}
	}
	if needClaims {
		uiOverage, uiUnnamed, uiMalformed := externalizedClaims(fields, p.UserInfoClaims)
		if uiMalformed {
			return Identity{}, p.fail(Denied, StageUserInfo, ReasonInvalidProfile)
		}
		if uiUnnamed {
			return Identity{}, p.overageFailure(StageUserInfo, "")
		}
		for _, name := range uiOverage {
			if id.sources[name] != IDToken {
				return Identity{}, p.overageFailure(StageUserInfo, name)
			}
		}
		for _, name := range p.UserInfoClaims {
			if id.sources[name] == IDToken {
				continue
			}
			if raw := fields[name]; raw != nil && string(raw) != "null" {
				id.claims[name] = raw
				id.sources[name] = UserInfo
			}
		}
	}
	for _, name := range tokenOverage {
		if id.sources[name] == Missing {
			return Identity{}, p.overageFailure(StageVerify, name)
		}
	}
	return id, nil
}
