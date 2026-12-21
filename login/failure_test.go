package login_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"testing"

	"github.com/mr-karan/authkit/login"
)

func TestFailureIs(t *testing.T) {
	sentinels := map[login.Kind]error{
		login.Denied:        login.ErrDenied,
		login.Unavailable:   login.ErrUnavailable,
		login.Misconfigured: login.ErrMisconfigured,
		login.Limited:       login.ErrLimited,
	}
	for kind := range sentinels {
		f := &login.Failure{Kind: kind}
		for other, target := range sentinels {
			if errors.Is(f, target) != (kind == other) {
				t.Errorf("unexpected match for %s against %v", kind, target)
			}
		}
	}
	var f *login.Failure
	if f.Error() == "" || f.Is(login.ErrDenied) || f.Unwrap() != nil || f.LogValue().Any() != nil {
		t.Fatal("unexpected nil failure behavior")
	}
}

func TestFailureLogValue(t *testing.T) {
	f := &login.Failure{
		Kind: login.Denied, Stage: login.StageVerify, Reason: login.ReasonAudienceInvalid,
		Provider: "test", Field: "aud", Audiences: []string{"private"},
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Error("login", "failure", f)
	var record struct{ Failure map[string]any }
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"kind": "denied", "stage": "verify", "reason": "audience_invalid", "provider": "test",
		"field": "aud", "oauth_code": "", "http_status": float64(0),
	}
	if !maps.Equal(record.Failure, want) {
		t.Fatalf("logged failure = %v, want %v", record.Failure, want)
	}
}
