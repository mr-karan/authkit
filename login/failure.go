package login

import (
	"errors"
	"log/slog"
)

// Use errors.Is to match a login failure by kind.
var (
	ErrDenied        = errors.New("authkit: login denied")
	ErrUnavailable   = errors.New("authkit: login unavailable")
	ErrMisconfigured = errors.New("authkit: login misconfigured")
	ErrLimited       = errors.New("authkit: login limited")
)

// Kind separates user rejection from operational failures.
type Kind string

const (
	Denied        Kind = "denied"
	Unavailable   Kind = "unavailable"
	Misconfigured Kind = "misconfigured"
	Limited       Kind = "limited"
)

// Stage identifies the part of the login flow that failed.
type Stage string

const (
	StageConfig    Stage = "config"
	StageDiscovery Stage = "discovery"
	StageRequest   Stage = "request"
	StageStart     Stage = "start"
	StageStore     Stage = "store"
	StageCallback  Stage = "callback"
	StageExchange  Stage = "exchange"
	StageVerify    Stage = "verify"
	StageUserInfo  Stage = "userinfo"
	StageHandlers  Stage = "handlers"
)

// Reason identifies the specific cause of a login failure.
type Reason string

const (
	ReasonRateLimited          Reason = "rate_limited"
	ReasonRateLimitUnavailable Reason = "rate_limit_unavailable"
	ReasonInvalidConfig        Reason = "invalid_config"
	ReasonUnknownProvider      Reason = "unknown_provider"
	ReasonWrongMethod          Reason = "wrong_method"
	ReasonTooManyAttempts      Reason = "too_many_attempts"
	ReasonStoreFull            Reason = "store_full"
	ReasonStoreDown            Reason = "store_down"
	ReasonInvalidCallback      Reason = "invalid_callback"
	ReasonWrongIssuer          Reason = "wrong_issuer"
	ReasonStateInvalid         Reason = "state_invalid"
	ReasonConfigChanged        Reason = "config_changed"
	ReasonCancelled            Reason = "cancelled"
	ReasonInvalidGrant         Reason = "invalid_grant"
	ReasonProviderRejected     Reason = "provider_rejected"
	ReasonProviderUnavailable  Reason = "provider_unavailable"
	ReasonClientRejected       Reason = "client_rejected"
	ReasonTimeout              Reason = "timeout"
	ReasonInvalidDiscovery     Reason = "invalid_discovery"
	ReasonWrongDiscoveryIssuer Reason = "wrong_discovery_issuer"
	ReasonInvalidResponse      Reason = "invalid_response"
	ReasonMissingIDToken       Reason = "missing_id_token"
	ReasonKeysUnavailable      Reason = "keys_unavailable"
	ReasonBadSignature         Reason = "bad_signature"
	ReasonInvalidToken         Reason = "invalid_token"
	ReasonInvalidClaims        Reason = "invalid_claims"
	ReasonNonceInvalid         Reason = "nonce_invalid"
	ReasonAudienceInvalid      Reason = "audience_invalid"
	ReasonPartyInvalid         Reason = "party_invalid"
	ReasonSubjectMismatch      Reason = "subject_mismatch"
	ReasonInvalidProfile       Reason = "invalid_profile"
	ReasonClaimOverage         Reason = "claim_overage"
)

// Failure contains only local codes, trusted configuration keys, numbers and,
// for audience_invalid, up to 5 aud values from the verified ID token. Use
// errors.As to inspect it. No upstream error, raw token or response is
// retained.
type Failure struct {
	Kind                       Kind
	Stage                      Stage
	Reason                     Reason
	Provider, Field, OAuthCode string
	HTTPStatus                 int
	// Audiences lists the ID token aud values that are neither ClientID nor in
	// TrustedAudiences, in token order. It is set only when Reason is
	// "audience_invalid" and is nil otherwise. It holds at most the first 5
	// refused values, so the token may carry more. Each non-printable rune,
	// including non-ASCII spaces and zero-width characters, becomes U+FFFD,
	// then each value is cut to at most 128 bytes, so a value may be
	// truncated. Error leaves them out. Log them with %q or a JSON handler so
	// the values stay distinct.
	Audiences []string
	cause     error
}

func (f *Failure) Error() string {
	if f == nil {
		return "<nil>"
	}
	msg := "authkit: " + string(f.Stage) + ": " + string(f.Reason)
	if f.Provider != "" {
		msg += " (" + f.Provider + ")"
	}
	if f.Field != "" {
		msg += " " + f.Field
	}
	return msg
}

// Is matches the sentinel for the failure's Kind.
func (f *Failure) Is(target error) bool {
	if f == nil {
		return false
	}
	switch f.Kind {
	case Denied:
		return target == ErrDenied
	case Unavailable:
		return target == ErrUnavailable
	case Misconfigured:
		return target == ErrMisconfigured
	case Limited:
		return target == ErrLimited
	}
	return false
}

// Unwrap returns only context.Canceled, context.DeadlineExceeded, or nil.
func (f *Failure) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.cause
}

// LogValue reports failure metadata without token audiences or upstream errors.
func (f *Failure) LogValue() slog.Value {
	if f == nil {
		return slog.Value{}
	}
	return slog.GroupValue(
		slog.String("kind", string(f.Kind)),
		slog.String("stage", string(f.Stage)),
		slog.String("reason", string(f.Reason)),
		slog.String("provider", f.Provider),
		slog.String("field", f.Field),
		slog.String("oauth_code", f.OAuthCode),
		slog.Int("http_status", f.HTTPStatus),
	)
}

func unknownProvider() *Failure {
	return &Failure{Kind: Denied, Stage: StageRequest, Reason: ReasonUnknownProvider}
}

func (p *provider) fail(kind Kind, stage Stage, reason Reason) *Failure {
	return &Failure{Kind: kind, Stage: stage, Reason: reason, Provider: p.Key}
}

func (p *provider) remoteFailure(stage Stage, code string, status int) *Failure {
	f := p.fail(Denied, stage, ReasonProviderRejected)
	f.HTTPStatus = status
	switch code {
	case "access_denied":
		f.Reason = ReasonCancelled
	case "invalid_grant":
		f.Reason = ReasonInvalidGrant
	case "server_error", "temporarily_unavailable":
		f.Kind, f.Reason = Unavailable, ReasonProviderUnavailable
	case "invalid_client", "unauthorized_client":
		f.Kind, f.Reason = Misconfigured, ReasonClientRejected
	case "invalid_scope", "invalid_request", "unsupported_response_type", "unsupported_grant_type":
	default:
		code = ""
	}
	if status == 429 || status >= 500 {
		f.Kind, f.Reason = Unavailable, ReasonProviderUnavailable
	}
	f.OAuthCode = code
	return f
}
