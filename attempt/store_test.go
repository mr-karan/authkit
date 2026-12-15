package attempt_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/mr-karan/authkit/attempt"
	"github.com/mr-karan/authkit/login"
	_ "modernc.org/sqlite"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The PostgreSQL test uses a fresh schema on a disposable database.
// Keep a separate pool for the second replica.
func TestStores(t *testing.T) {
	m, err := attempt.NewMemory(4)
	must(t, err)
	t.Run("memory", func(t *testing.T) { exercise(t, m, m) })
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "test.db") + "?_pragma=busy_timeout(5000)"
		open := func() *sql.DB {
			db, err := sql.Open("sqlite", path)
			must(t, err)
			t.Cleanup(func() { db.Close() })
			return db
		}
		db := open()
		_, err := db.Exec(attempt.SQLiteSchema)
		must(t, err)
		a, err := attempt.NewSQLite(db, 4)
		must(t, err)
		b, err := attempt.NewSQLite(open(), 4)
		must(t, err)
		exercise(t, a, b)
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("AUTHKIT_TEST_POSTGRES")
		if dsn == "" {
			t.Skip("set AUTHKIT_TEST_POSTGRES to an isolated PostgreSQL test database")
		}
		schema := fmt.Sprintf("authkit_%x", rand.Text())
		open := func() *sql.DB {
			db, err := sql.Open("pgx", dsn)
			must(t, err)
			db.SetMaxOpenConns(1)
			t.Cleanup(func() { db.Close() })
			return db
		}
		db := open()
		_, err := db.Exec("CREATE SCHEMA " + schema)
		must(t, err)
		t.Cleanup(func() { _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); must(t, err) })
		db2 := open()
		for _, conn := range []*sql.DB{db, db2} {
			_, err = conn.Exec("SET search_path TO " + schema)
			must(t, err)
		}
		_, err = db.Exec(attempt.PostgresSchema)
		must(t, err)
		a, err := attempt.NewPostgres(db, 4)
		must(t, err)
		b, err := attempt.NewPostgres(db2, 4)
		must(t, err)
		exercise(t, a, b)
	})
}

func exercise(t *testing.T, a, b login.AttemptStore) {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 1, 1, 1, 1, time.UTC)
	v := login.Attempt{
		Fingerprint: [32]byte{7},
		CallbackURL: "https://example.org/done",
		Nonce:       rand.Text(),
		Verifier:    rand.Text(),
		Next:        "/reports",
		Expires:     now.Add(time.Minute),
	}
	key := [32]byte{3}
	must(t, a.Put(ctx, key, v, now))
	changed := v
	changed.Next = "/other"
	if b.Put(ctx, key, changed, now) == nil {
		t.Fatal("collision overwrote a live attempt")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		s := []login.AttemptStore{a, b}[i%2]
		wg.Go(func() {
			got, ok, err := s.Take(ctx, key, now)
			if err != nil {
				t.Error(err)
			}
			if ok {
				if got != v {
					t.Error("incorrect record")
				}
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("expected one winner", wins.Load())
	}
	wins.Store(0)
	for i := range 16 {
		s := []login.AttemptStore{a, b}[i%2]
		wg.Go(func() {
			err := s.Put(ctx, [32]byte{byte(i)}, v, now)
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, login.ErrFull) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 4 {
		t.Fatal("capacity violated", wins.Load())
	}
	for i := range 16 {
		_, ok, err := a.Take(ctx, [32]byte{byte(i)}, v.Expires)
		must(t, err)
		if ok {
			t.Fatal("accepted expired attempt")
		}
	}
	later := v
	later.Expires = v.Expires.Add(time.Minute)
	must(t, b.Put(ctx, key, later, v.Expires))
	if s, ok := a.(*attempt.SQL); ok {
		n, err := s.Purge(ctx, later.Expires)
		must(t, err)
		if n != 1 {
			t.Fatalf("purged %d rows", n)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := a.Take(cancelled, key, now); err == nil {
		t.Fatal("ignored cancellation")
	}
	if err := a.Put(ctx, key, v, v.Expires); err == nil {
		t.Fatal("inserted expired attempt")
	}
}

func TestInvalidStore(t *testing.T) {
	if _, err := attempt.NewMemory(0); err == nil {
		t.Fatal("zero capacity")
	}
	if _, err := attempt.NewSQLite(nil, 1); err == nil {
		t.Fatal("nil db")
	}
	if _, err := attempt.NewPostgres(nil, 1); err == nil {
		t.Fatal("nil db")
	}
}
