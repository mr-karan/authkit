package login

// Kind separates user rejection from operational failures.
type Kind string

const (
	Denied        Kind = "denied"
	Unavailable   Kind = "unavailable"
	Misconfigured Kind = "misconfigured"
	Limited       Kind = "limited"
)

// Failure contains only local codes, trusted configuration keys, numbers and,
// for audience_invalid, up to 5 aud values from the verified ID token. Use
// errors.As to inspect it. No upstream error, raw token or response is
// retained.
type Failure struct {
	Kind                       Kind
	Stage, Reason              string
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
}

func (f *Failure) Error() string {
	msg := "authkit: " + f.Stage + ": " + f.Reason
	if f.Provider != "" {
		msg += " (" + f.Provider + ")"
	}
	if f.Field != "" {
		msg += " " + f.Field
	}
	return msg
}

func unknownProvider() *Failure {
	return &Failure{Kind: Denied, Stage: "request", Reason: "unknown_provider"}
}

func (p *provider) fail(kind Kind, stage, reason string) *Failure {
	return &Failure{Kind: kind, Stage: stage, Reason: reason, Provider: p.Key}
}

func (p *provider) remoteFailure(stage, code string, status int) *Failure {
	f := p.fail(Denied, stage, "provider_rejected")
	f.HTTPStatus = status
	switch code {
	case "access_denied":
		f.Reason = "cancelled"
	case "invalid_grant":
		f.Reason = "invalid_grant"
	case "server_error", "temporarily_unavailable":
		f.Kind, f.Reason = Unavailable, "provider_unavailable"
	case "invalid_client", "unauthorized_client":
		f.Kind, f.Reason = Misconfigured, "client_rejected"
	case "invalid_scope", "invalid_request", "unsupported_response_type", "unsupported_grant_type":
	default:
		code = ""
	}
	if status == 429 || status >= 500 {
		f.Kind, f.Reason = Unavailable, "provider_unavailable"
	}
	f.OAuthCode = code
	return f
}
