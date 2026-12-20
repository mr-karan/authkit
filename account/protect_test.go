package account_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mr-karan/authkit/store/memory"
)

func TestProtect(t *testing.T) {
	s := local(t, memory.NewAccounts())
	var hits int
	h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	send := func(method string, header http.Header) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+"/settings", nil)
		for k, v := range header {
			r.Header[k] = v
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, c := range []struct {
		method string
		header http.Header
	}{
		{"GET", nil},
		{"HEAD", http.Header{"Sec-Fetch-Site": {"cross-site"}}},
		{"POST", http.Header{"Origin": {origin}}},
		{"POST", http.Header{"Origin": {origin}, "Sec-Fetch-Site": {"same-origin"}}},
		{"DELETE", http.Header{"Origin": {origin}}},
	} {
		before := hits
		w := send(c.method, c.header)
		if w.Code != http.StatusNoContent || hits != before+1 {
			t.Fatalf("%s %v refused: %d", c.method, c.header, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "same-origin" {
			t.Fatal("missing response headers")
		}
	}
	for _, c := range []struct {
		method string
		header http.Header
	}{
		{"POST", nil},
		{"PUT", nil},
		{"PATCH", nil},
		{"DELETE", nil},
		{"POST", http.Header{"Origin": {"null"}}},
		{"POST", http.Header{"Origin": {""}}},
		{"POST", http.Header{"Origin": {"https://evil.example"}}},
		{"POST", http.Header{"Origin": {"http://app.example"}}},
		{"POST", http.Header{"Origin": {"https://app.example:443"}}},
		{"POST", http.Header{"Origin": {"https://app.example/"}}},
		{"POST", http.Header{"Origin": {"https://APP.example"}}},
		{"POST", http.Header{"Origin": {"https://app.example.evil.example"}}},
		{"POST", http.Header{"Origin": {origin, origin}}},
		{"POST", http.Header{"Origin": {origin + ", https://evil.example"}}},
		{"POST", http.Header{"Origin": {origin}, "Sec-Fetch-Site": {"cross-site"}}},
		{"POST", http.Header{"Origin": {origin}, "Sec-Fetch-Site": {"same-site"}}},
		{"POST", http.Header{"Sec-Fetch-Site": {"same-origin"}}},
		{"POST", http.Header{"Sec-Fetch-Site": {"none"}}},
	} {
		before := hits
		if w := send(c.method, c.header); w.Code != http.StatusForbidden || hits != before {
			t.Fatalf("%s %v passed: %d", c.method, c.header, w.Code)
		}
	}
}
