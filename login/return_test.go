package login_test

import (
	"fmt"
	"testing"

	"github.com/mr-karan/authkit/login"
)

func TestReturnPath(t *testing.T) {
	for _, c := range []struct{ prefix, raw, want string }{
		{"/reports", "/reports", "/reports"},
		{"/reports", "/reports/1?page=2#top", "/reports/1?page=2"},
		{"/reports", "/reports/a?next=//evil.example", "/reports/a?next=//evil.example"},
		{"/", "/anything/at/all", "/anything/at/all"},
		{"/reports", "/reportsx", "/home"},
		{"/reports", "/admin", "/home"},
		{"/", "", "/home"},
		{"/", "https://evil.example/", "/home"},
		{"/", "http:/evil.example", "/home"},
		{"/", "//evil.example/", "/home"},
		{"/", "///evil.example/", "/home"},
		{"/", "/\\evil.example", "/home"},
		{"/", "\\\\evil.example", "/home"},
		{"/", "javascript:alert(1)", "/home"},
		{"/", " /reports", "/home"},
		{"/", "/reports\n", "/home"},
		{"/", "/reports/../admin", "/home"},
		{"/", "/reports/%2e%2e/admin", "/home"},
		{"/", "/%2F%2Fevil.example", "/home"},
		{"/", "/a?x=%0d%0aSet-Cookie:x", "/home"},
		{"/", "/user@evil.example", "/user@evil.example"},
	} {
		if got := login.ReturnPath(c.prefix, "/home", c.raw); got != c.want {
			t.Errorf("ReturnPath(%q, %q) = %q, want %q", c.prefix, c.raw, got, c.want)
		}
	}
}

func ExampleReturnPath() {
	fmt.Println(login.ReturnPath("/reports", "/reports", "/reports/7?tab=notes"))
	fmt.Println(login.ReturnPath("/reports", "/reports", "//evil.example/reports"))
	// Output:
	// /reports/7?tab=notes
	// /reports
}
