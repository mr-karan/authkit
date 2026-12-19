package login

import (
	"fmt"
	"strings"
	"testing"
)

func TestDestination(t *testing.T) {
	p := provider{Provider: Provider{ReturnPrefix: "/admin", Fallback: "/admin/"}}
	for _, bad := range []string{"", "/admin2", "/admin/../root", "//host", "/admin//host", "/admin/%2Fother", "/admin/%252Fother", "/admin/%2e%2e", "/admin/%5Cother", "/admin?bad=%0a", "/admin\t", "/admin\\evil", "https://app.example/admin", "/admin?bad=%"} {
		if p.destination(bad) != p.Fallback {
			t.Errorf("unsafe path %q", bad)
		}
	}
	for _, good := range []string{"/admin", "/admin/ok", "/admin/list?x=a%20b"} {
		if p.destination(good+"#part") != good {
			t.Errorf("lost %q", good)
		}
	}
}

func TestDomainIn(t *testing.T) {
	for _, bad := range []string{"", "@example.org", "a@@example.org", "a@sub.example.org", "a@example.org.", "a@example.org ", "Bad <a@example.org>", "a@-example.org", "a@ex ample.org", " a@example.org"} {
		if DomainIn(bad, []string{"example.org"}) {
			t.Errorf("matched %q", bad)
		}
	}
	if !DomainIn("A@EXAMPLE.org", []string{" example.org "}) || DomainIn("a@example.org", nil) {
		t.Fatal("domain match")
	}
}

func TestConfiguration(t *testing.T) {
	good := Provider{
		Issuer:       "https://id.example",
		ClientID:     "test",
		Auth:         PublicClient(),
		CallbackURL:  "https://app.example/return",
		ReturnPrefix: "/",
		Fallback:     "/",
	}
	for _, change := range []func(*provider){
		func(p *provider) { p.Issuer = "http://id.example" },
		func(p *provider) { p.CallbackURL = "http://app.example/return" },
		func(p *provider) { p.CallbackURL = "https://app.example/return?next=/" },
		func(p *provider) { p.Auth = Auth{} },
		func(p *provider) { p.Auth = ClientSecretBasic("") },
		func(p *provider) { p.SigningAlgorithms = []string{"HS256"} },
		func(p *provider) { p.Fallback = "//other.example" },
		func(p *provider) { p.UserInfoClaims = []string{""} },
		func(p *provider) { p.UserInfoClaims = []string{"bad name"} },
		func(p *provider) { p.UserInfoClaims = []string{"email"} },
		func(p *provider) { p.UserInfoClaims = []string{"email_verified"} },
		func(p *provider) { p.UserInfoClaims = []string{"sub"} },
		func(p *provider) { p.UserInfoClaims = []string{"iss"} },
		func(p *provider) { p.UserInfoClaims = []string{"_claim_names"} },
		func(p *provider) { p.UserInfoClaims = []string{"_claim_sources"} },
	} {
		p := provider{Provider: good}
		change(&p)
		if p.validate(true) == "" {
			t.Error("accepted invalid registration")
		}
	}
	p := provider{Provider: good}
	p.CallbackURL = "http://127.0.0.1:9000/return"
	if p.validate(false) == "" || p.validate(true) != "" || p.secure {
		t.Fatal("loopback policy")
	}
	good.Auth = ClientSecretPost("must-be-redacted")
	if strings.Contains(fmt.Sprintf("%+v %#v", good, good), "must-be-redacted") {
		t.Fatal("credential in formatted config")
	}
}
