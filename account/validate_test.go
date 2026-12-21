package account_test

import (
	"strings"
	"testing"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/store/memory"
)

func TestNormalizeEmail(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{" Alice@Example.ORG ", "alice@example.org", true},
		{"a@b", "a@b", true},
		{strings.Repeat("a", 242) + "@example.org", strings.Repeat("a", 242) + "@example.org", true},
		{"", "", false},
		{"   ", "", false},
		{"not-an-address", "", false},
		{"Alice <alice@example.org>", "", false},
		{strings.Repeat("a", 243) + "@example.org", "", false},
		{"a@b@example.org", "", false},
		{"a b@example.org", "", false},
		{"a\x00@example.org", "", false},
		{"älice@example.org", "", false},
		{"alice@exämple.org", "", false},
	} {
		got, ok := account.NormalizeEmail(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeEmail(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNormalizeUsername(t *testing.T) {
	maxName := strings.Repeat("a", account.MaxUsernameLength)
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{" Alice_1.2-3 ", "alice_1.2-3", true},
		{maxName, maxName, true},
		{maxName + "a", "", false},
		{"", "", false},
		{"   ", "", false},
		{".alice", "", false},
		{"-alice", "", false},
		{"_alice", "", false},
		{"bad name", "", false},
		{"alice@example.org", "", false},
		{"älice", "", false},
	} {
		got, ok := account.NormalizeUsername(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeUsername(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestValidGroup(t *testing.T) {
	if account.MaxGroups != 1024 || account.MaxGroupLength != 256 || account.MaxUsernameLength != 63 {
		t.Fatalf("unexpected exported limits: %d %d %d", account.MaxGroups, account.MaxGroupLength, account.MaxUsernameLength)
	}
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"ops", true},
		{"team/platform:oncall", true},
		{"日本語", true},
		{strings.Repeat("g", account.MaxGroupLength), true},
		{"", false},
		{strings.Repeat("g", account.MaxGroupLength+1), false},
		{string([]byte{0xff, 0xfe}), false},
		{"bad\x00group", false},
		{"bad\ngroup", false},
		{"bad\tgroup", false},
		{"bad\x7fgroup", false},
	} {
		if got := account.ValidGroup(tc.in); got != tc.ok {
			t.Errorf("ValidGroup(%q) = %v, want %v", tc.in, got, tc.ok)
		}
	}
}

func TestParseOrigin(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
		dev  bool
		ok   bool
	}{
		{"https://app.example.org", "https://app.example.org", false, true},
		{"https://app.example.org:8443", "https://app.example.org:8443", false, true},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", true, true},
		{"http://localhost:8080", "http://localhost:8080", true, true},
		{"http://localhost", "http://localhost", true, true},
		{"http://[::1]:8080", "http://[::1]:8080", true, true},
		{"https://app.example.org:1", "https://app.example.org:1", false, true},
		{"https://app.example.org:65535", "https://app.example.org:65535", false, true},
		{"https://app.example.org:443", "", false, false},
		{"https://app.example.org:0", "", false, false},
		{"https://app.example.org:0443", "", false, false},
		{"https://app.example.org:99999", "", false, false},
		{"http://localhost:0", "", false, false},
		{"http://localhost:80", "", false, false},
		{"http://example.org", "", false, false},
		{"http://127.0.0.2:8080", "", false, false},
		{"https://APP.example.org", "", false, false},
		{"https://exämple.org", "", false, false},
		{"https://app.example.org/", "", false, false},
		{"https://app.example.org/auth", "", false, false},
		{"https://app.example.org?a=1", "", false, false},
		{"https://app.example.org#frag", "", false, false},
		{"https://user@app.example.org", "", false, false},
		{"https://app.example.org:", "", false, false},
		{"", "", false, false},
	} {
		got, dev, err := account.ParseOrigin(tc.raw)
		if (err == nil) != tc.ok || got != tc.want || dev != tc.dev {
			t.Errorf("ParseOrigin(%q) = (%q, %v, %v), want (%q, %v, ok=%v)", tc.raw, got, dev, err, tc.want, tc.dev, tc.ok)
			continue
		}
		// Must agree with account.New.
		_, newErr := account.New(account.Config{
			Store:       memory.NewAccounts(),
			Origin:      tc.raw,
			CookieName:  "app",
			Development: dev,
			Roles:       map[string][]string{"member": {}},
		})
		if (newErr == nil) != tc.ok {
			t.Errorf("account.New(%q, dev=%v) err=%v, want ok=%v", tc.raw, dev, newErr, tc.ok)
		}
	}
}
