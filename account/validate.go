package account

import (
	"errors"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxUsernameLength is the maximum length in bytes of a normalized username.
	MaxUsernameLength = 63
	// MaxGroups is the maximum number of groups stored on an OIDC account.
	MaxGroups = 1024
	// MaxGroupLength is the maximum length in bytes of a single stored group name.
	MaxGroupLength = 256
)

// NormalizeEmail trims surrounding whitespace, lowercases s, and reports
// whether the normalized result is a bare ASCII email address accepted by
// CreateLocal, ProvisionOIDC, Invite, and AdmitOIDC (at most 254 bytes, one
// "@", no display name, printable ASCII 33..126 only). Because trimming and
// lowercasing run first, only the returned value is guaranteed to be ASCII.
func NormalizeEmail(s string) (string, bool) {
	n := normalize(s)
	a, err := mail.ParseAddress(n)
	if err != nil || a.Address != n || a.Name != "" || len(n) > 254 ||
		strings.Count(n, "@") != 1 ||
		strings.IndexFunc(n, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return "", false
	}
	return n, true
}

// NormalizeUsername trims surrounding whitespace, lowercases s, and reports
// whether the normalized result is a username accepted by CreateLocal,
// ProvisionOIDC, Invite, and AdmitOIDC (1 to MaxUsernameLength ASCII
// characters matching ^[a-z0-9][a-z0-9_.-]{0,62}$). Because trimming and
// lowercasing run first, only the returned value is guaranteed to be ASCII.
func NormalizeUsername(s string) (string, bool) {
	n := normalize(s)
	if !label.MatchString(n) {
		return "", false
	}
	return n, true
}

// ValidGroup reports whether g can be stored in Admission.Groups:
// 1 to MaxGroupLength bytes of valid UTF-8 with no Unicode control characters.
func ValidGroup(g string) bool {
	return len(g) > 0 && len(g) <= MaxGroupLength && utf8.ValidString(g) &&
		strings.IndexFunc(g, unicode.IsControl) < 0
}

// ParseOrigin validates raw as a canonical origin accepted by Config.Origin.
// It accepts lowercase printable ASCII https origins (excluding default port
// 443) and loopback http origins on 127.0.0.1, localhost, or [::1] (excluding
// default port 80), with no userinfo, path, query, fragment, or trailing colon.
// An explicit port must be a canonical decimal in 1..65535.
// development is true when raw is a loopback http origin.
func ParseOrigin(raw string) (origin string, development bool, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme+"://"+u.Host != raw ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ":") ||
		strings.IndexFunc(u.Host, func(r rune) bool { return r < 33 || r > 126 }) >= 0 ||
		(u.Port() != "" && !validPort(u.Port())) ||
		(u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		return "", false, errors.New("account: invalid origin")
	}
	switch {
	case u.Scheme == "https":
		return raw, false, nil
	case u.Scheme == "http" && slices.Contains(loopback, u.Hostname()):
		return raw, true, nil
	default:
		return "", false, errors.New("account: invalid origin")
	}
}

// validPort reports whether s is a canonical decimal port in 1..65535.
func validPort(s string) bool {
	n, ok := parseCanonicalUint(s, 16)
	return ok && n > 0
}

// parseCanonicalUint parses s as an unsigned decimal that fits in bits and
// has no sign, leading zero, or surrounding whitespace.
func parseCanonicalUint(s string, bits int) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil && strconv.FormatUint(n, 10) == s
}
