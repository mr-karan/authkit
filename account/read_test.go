package account

import (
	"context"
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// A single-writer pool is busy. Session checks and lookups still answer
// from the read pool.
func TestReadDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.db")
	writer, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	check(t, err)
	t.Cleanup(func() { writer.Close() })
	writer.SetMaxOpenConns(1)
	for _, step := range SQLiteMigrations {
		_, err := writer.Exec(step)
		check(t, err)
	}
	reader, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	check(t, err)
	t.Cleanup(func() { reader.Close() })

	cfg := Config{DB: writer, ReadDB: reader, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}}}
	s, err := New(cfg)
	check(t, err)
	t.Cleanup(s.Close)
	password := rand.Text()
	_, err = s.CreateLocal(t.Context(), "alice", "alice@example.org", "member", password)
	check(t, err)
	ck := signIn(t, s.Routes(), "alice", password, 303)

	busy, err := writer.Conn(t.Context())
	check(t, err)
	defer busy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := s.Authenticate(get(ck).WithContext(ctx)); err != nil {
		t.Fatalf("Authenticate queued behind the writer: %v", err)
	}
	if _, err := s.LookupID(ctx, "alice"); err != nil {
		t.Fatalf("LookupID queued behind the writer: %v", err)
	}
	if _, err := s.List(ctx); err != nil {
		t.Fatalf("List queued behind the writer: %v", err)
	}

	// Without ReadDB the same check waits for the writer.
	cfg.ReadDB = nil
	primary, err := New(cfg)
	check(t, err)
	t.Cleanup(primary.Close)
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := primary.Authenticate(get(ck).WithContext(short)); err != ErrUnavailable {
		t.Fatalf("got %v, want ErrUnavailable from a busy writer", err)
	}
}
