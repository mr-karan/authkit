package account_test

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
)

const (
	testPassword = "correct-horse-battery-staple"
	// compatHash was produced by github.com/alexedwards/argon2id v1.0.0
	// CreateHash(testPassword, &Params{Memory: 16384, Iterations: 1,
	// Parallelism: 1, SaltLength: 16, KeyLength: 32}).
	compatHash = "$argon2id$v=19$m=16384,t=1,p=1$Dpbdios1QftCk7Yk610bQQ$AMH8+CLNV9MEnmtP5mZiv6HPCUskG6WD3pNfEm+ueJQ"
	compatSalt = "Dpbdios1QftCk7Yk610bQQ"
	compatKey  = "AMH8+CLNV9MEnmtP5mZiv6HPCUskG6WD3pNfEm+ueJQ"
)

func newTestArgon2id(t testing.TB, cfg account.Argon2idConfig) *account.Argon2id {
	t.Helper()
	cfg.Memory = 16 * 1024
	cfg.Parallelism = 1
	if cfg.Iterations == 0 {
		cfg.Iterations = 1
	}
	h, err := account.NewArgon2id(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestArgon2idVerifiesLegacyHash(t *testing.T) {
	h := newTestArgon2id(t, account.Argon2idConfig{})
	if ok, err := h.Verify(t.Context(), testPassword, compatHash); err != nil || !ok {
		t.Fatalf("Verify(correct) = %v, %v; want true, nil", ok, err)
	}
	if ok, err := h.Verify(t.Context(), "wrong-horse-battery-staple", compatHash); err != nil || ok {
		t.Fatalf("Verify(wrong) = %v, %v; want false, nil", ok, err)
	}
}

func TestHashWritesPHC(t *testing.T) {
	h := newTestArgon2id(t, account.Argon2idConfig{})
	phc := regexp.MustCompile(`^\$argon2id\$v=19\$m=16384,t=1,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	first, err := h.Hash(t.Context(), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.Hash(t.Context(), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !phc.MatchString(first) || first == second {
		t.Fatalf("Hash = %q, %q; want distinct PHC strings", first, second)
	}
	if ok, err := h.Verify(t.Context(), testPassword, first); err != nil || !ok {
		t.Fatalf("Verify(own hash) = %v, %v", ok, err)
	}

	long := newTestArgon2id(t, account.Argon2idConfig{SaltLength: 32, KeyLength: 64})
	encoded, err := long.Hash(t.Context(), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.Verify(t.Context(), testPassword, encoded); err != nil || !ok {
		t.Fatalf("Verify(32-byte salt, 64-byte key) = %v, %v", ok, err)
	}
}

func TestPHCRejectsMalformed(t *testing.T) {
	h := newTestArgon2id(t, account.Argon2idConfig{})
	b64 := func(n int) string { return base64.RawStdEncoding.EncodeToString(make([]byte, n)) }
	phc := func(params, salt, key string) string {
		return "$argon2id$v=19$" + params + "$" + salt + "$" + key
	}
	const params = "m=16384,t=1,p=1"
	for name, encoded := range map[string]string{
		"empty":                 "",
		"wrong version":         strings.Replace(compatHash, "v=19", "v=16", 1),
		"missing version":       "$argon2id$" + params + "$" + compatSalt + "$" + compatKey,
		"argon2i":               strings.Replace(compatHash, "argon2id", "argon2i", 1),
		"argon2d":               strings.Replace(compatHash, "argon2id", "argon2d", 1),
		"extra segment":         compatHash + "$x",
		"leading zero":          phc("m=016384,t=1,p=1", compatSalt, compatKey),
		"plus sign":             phc("m=+16384,t=1,p=1", compatSalt, compatKey),
		"extra param":           phc(params+",k=1", compatSalt, compatKey),
		"reordered params":      phc("t=1,m=16384,p=1", compatSalt, compatKey),
		"missing param":         phc("m=16384,t=1", compatSalt, compatKey),
		"space in params":       phc("m=16384, t=1,p=1", compatSalt, compatKey),
		"leading space":         " " + compatHash,
		"trailing newline":      compatHash + "\n",
		"newline in salt":       phc(params, compatSalt[:10]+"\n"+compatSalt[10:], compatKey),
		"padded salt":           phc(params, compatSalt+"==", compatKey),
		"nonzero trailing bits": phc(params, compatSalt, compatKey[:42]+"R"),
		"url alphabet":          phc(params, compatSalt, strings.ReplaceAll(compatKey, "+", "-")),
		"oversized encoding":    phc(params, compatSalt, compatKey+strings.Repeat("A", 400)),
		"salt too short":        phc(params, b64(7), compatKey),
		"salt too long":         phc(params, b64(65), compatKey),
		"key too short":         phc(params, compatSalt, b64(15)),
		"key too long":          phc(params, compatSalt, b64(65)),
		"memory zero":           phc("m=0,t=1,p=1", compatSalt, compatKey),
		"memory above max":      phc("m=32768,t=1,p=1", compatSalt, compatKey),
		"memory overflow":       phc("m=4294967296,t=1,p=1", compatSalt, compatKey),
		"memory below 8p":       phc("m=8,t=1,p=4", compatSalt, compatKey),
		"iterations zero":       phc("m=16384,t=0,p=1", compatSalt, compatKey),
		"iterations above max":  phc("m=16384,t=17,p=1", compatSalt, compatKey),
		"parallelism zero":      phc("m=16384,t=1,p=0", compatSalt, compatKey),
		"parallelism above max": phc("m=16384,t=1,p=17", compatSalt, compatKey),
		"parallelism overflow":  phc("m=16384,t=1,p=256", compatSalt, compatKey),
	} {
		t.Run(name, func(t *testing.T) {
			if ok, err := h.Verify(t.Context(), testPassword, encoded); ok || !errors.Is(err, account.ErrUnavailable) {
				t.Fatalf("Verify(%q) = %v, %v; want false, ErrUnavailable", encoded, ok, err)
			}
		})
	}
}

func TestArgon2idQueueAbsorbsBurst(t *testing.T) {
	h := newTestArgon2id(t, account.Argon2idConfig{MaxConcurrent: 1, MaxQueue: 4})
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if ok, err := h.Verify(t.Context(), testPassword, compatHash); err != nil || !ok {
				t.Errorf("Verify = %v, %v; want true, nil", ok, err)
			}
		})
	}
	wg.Wait()
}

func TestArgon2idQueueFullReturnsUnavailable(t *testing.T) {
	// Each Hash takes hundreds of milliseconds, so one runs, one waits, and
	// the rest find the queue full.
	h := newTestArgon2id(t, account.Argon2idConfig{Iterations: 32, MaxConcurrent: 1, MaxQueue: 1})
	start := make(chan struct{})
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for range cap(errs) {
		wg.Go(func() {
			<-start
			_, err := h.Hash(t.Context(), testPassword)
			errs <- err
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	var done, unavailable int
	for err := range errs {
		switch {
		case err == nil:
			done++
		case errors.Is(err, account.ErrUnavailable):
			unavailable++
		default:
			t.Fatalf("Hash = %v", err)
		}
	}
	if done < 1 || done > 2 || unavailable < 1 {
		t.Fatalf("completed %d, unavailable %d; want 1..2 completed (1 running + 1 queued) and the rest unavailable", done, unavailable)
	}
}

func TestArgon2idContextCanceled(t *testing.T) {
	t.Run("before acquire", func(t *testing.T) {
		h := newTestArgon2id(t, account.Argon2idConfig{})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := h.Hash(ctx, testPassword); !errors.Is(err, context.Canceled) {
			t.Fatalf("Hash = %v; want context.Canceled", err)
		}
		if _, err := h.Verify(ctx, testPassword, compatHash); !errors.Is(err, context.Canceled) {
			t.Fatalf("Verify = %v; want context.Canceled", err)
		}
	})

	t.Run("while queued", func(t *testing.T) {
		h := newTestArgon2id(t, account.Argon2idConfig{Iterations: 32, MaxConcurrent: 1, MaxQueue: 1})
		slow := make(chan error, 1)
		go func() {
			_, err := h.Hash(t.Context(), testPassword)
			slow <- err
		}()
		// Wait until the slow Hash holds the only slot: a queued probe then
		// times out with its own context error. A probe can see the queue
		// full while the slow Hash moves from its queue place to the slot.
		for deadline := time.Now().Add(5 * time.Second); ; {
			if time.Now().After(deadline) {
				t.Fatal("queued probe never returned its context error")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
			_, err := h.Verify(ctx, testPassword, compatHash)
			cancel()
			if errors.Is(err, context.DeadlineExceeded) {
				break
			}
			if err != nil && !errors.Is(err, account.ErrUnavailable) {
				t.Fatalf("probe Verify = %v", err)
			}
		}

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(20*time.Millisecond, cancel)
		if _, err := h.Verify(ctx, testPassword, compatHash); !errors.Is(err, context.Canceled) || errors.Is(err, account.ErrUnavailable) {
			t.Fatalf("queued Verify = %v; want context.Canceled", err)
		}
		// The canceled waiter returned its queue place, so this caller waits
		// for the slot instead of getting ErrUnavailable.
		if ok, err := h.Verify(t.Context(), testPassword, compatHash); err != nil || !ok {
			t.Fatalf("Verify after cancel = %v, %v; want true, nil", ok, err)
		}
		if err := <-slow; err != nil {
			t.Fatalf("slow Hash = %v", err)
		}
	})
}

func TestArgon2idRejectsInvalidConfig(t *testing.T) {
	for name, cfg := range map[string]account.Argon2idConfig{
		"negative MaxConcurrent": {MaxConcurrent: -1},
		"negative MaxQueue":      {MaxQueue: -1},
		"salt too short":         {SaltLength: 7},
		"salt too long":          {SaltLength: 1025},
		"key too short":          {KeyLength: 15},
		"key too long":           {KeyLength: 1025},
		"memory below 8p":        {Memory: 31, Parallelism: 4},
	} {
		if _, err := account.NewArgon2id(cfg); err == nil {
			t.Errorf("%s: NewArgon2id(%+v) succeeded", name, cfg)
		}
	}
	if _, err := account.NewArgon2id(account.Argon2idConfig{}); err != nil {
		t.Fatalf("NewArgon2id(defaults) = %v", err)
	}
}

func BenchmarkArgon2idVerify(b *testing.B) {
	h, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Iterations: 1, Parallelism: 1, MaxConcurrent: 2})
	if err != nil {
		b.Fatal(err)
	}
	encoded, err := h.Hash(b.Context(), testPassword)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if ok, err := h.Verify(b.Context(), testPassword, encoded); err != nil || !ok {
			b.Fatalf("Verify = %v, %v", ok, err)
		}
	}
}
