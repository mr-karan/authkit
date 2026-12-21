package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"
)

// PasswordHasher hashes and verifies local account passwords. Implementations
// must bound concurrent work, return ctx.Err() when ctx ends first, and return
// ErrUnavailable on capacity exhaustion.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, encodedHash string) (bool, error)
}

// Argon2idConfig configures the default Argon2id hasher. Zero fields use safe
// defaults: 64 MiB memory, 3 iterations, parallelism 2, 16-byte salt, 32-byte
// key, MaxMemory equal to Memory, MaxIterations equal to max(4*Iterations, 16),
// MaxParallelism equal to max(4*Parallelism, 16), MaxConcurrent equal to
// GOMAXPROCS clamped to 2..4, and MaxQueue equal to 4*MaxConcurrent.
//
// At most MaxConcurrent hashes run at once and at most MaxQueue callers wait
// for a slot. A caller beyond that gets ErrUnavailable. A waiting caller whose
// context ends gets ctx.Err().
//
// During a rolling cost increase, the dummy hash for unknown usernames uses the
// new parameters while older accounts still verify with their stored cost, so
// response timing can temporarily distinguish existing usernames until hashes
// are upgraded.
type Argon2idConfig struct {
	Memory         uint32
	Iterations     uint32
	Parallelism    uint8
	SaltLength     uint32
	KeyLength      uint32
	MaxMemory      uint32 // upper bound accepted when verifying existing hashes
	MaxIterations  uint32 // upper bound accepted when verifying existing hashes
	MaxParallelism uint8  // upper bound accepted when verifying existing hashes
	MaxConcurrent  int
	MaxQueue       int
}

// Argon2id is a concurrency-bounded Argon2id PasswordHasher that reads and
// writes PHC strings of the form $argon2id$v=19$m=M,t=T,p=P$salt$key.
type Argon2id struct {
	params         argon2Params
	saltLength     uint32
	keyLength      uint32
	maxMemory      uint32
	maxIterations  uint32
	maxParallelism uint8
	maxSaltLength  uint32
	maxKeyLength   uint32
	maxEncodedLen  int
	slots          chan struct{}
	queue          chan struct{}
}

type argon2Params struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

var phcBase64 = base64.RawStdEncoding.Strict()

// NewArgon2id validates cfg and returns a PasswordHasher.
func NewArgon2id(cfg Argon2idConfig) (*Argon2id, error) {
	p := argon2Params{
		memory:      cmp.Or(cfg.Memory, uint32(64*1024)),
		iterations:  cmp.Or(cfg.Iterations, uint32(3)),
		parallelism: cmp.Or(cfg.Parallelism, uint8(2)),
	}
	saltLen := cmp.Or(cfg.SaltLength, uint32(16))
	keyLen := cmp.Or(cfg.KeyLength, uint32(32))
	maxMem := cmp.Or(cfg.MaxMemory, p.memory)
	maxIter := cfg.MaxIterations
	if maxIter == 0 {
		maxIter = uint32(min(max(uint64(p.iterations)*4, 16), uint64(math.MaxUint32)))
	}
	maxPar := cfg.MaxParallelism
	if maxPar == 0 {
		maxPar = uint8(min(max(uint64(p.parallelism)*4, 16), uint64(math.MaxUint8)))
	}
	maxConc := cmp.Or(cfg.MaxConcurrent, max(2, min(runtime.GOMAXPROCS(0), 4)))
	maxQueue := cmp.Or(cfg.MaxQueue, 4*maxConc)
	if maxConc < 0 || maxQueue < 0 || p.memory < uint32(8)*uint32(p.parallelism) ||
		saltLen < 8 || saltLen > 1024 ||
		keyLen < 16 || keyLen > 1024 ||
		maxMem < p.memory || maxIter < p.iterations || maxPar < p.parallelism {
		return nil, errors.New("account: invalid Argon2id configuration")
	}
	maxSalt := max(saltLen, uint32(64))
	maxKey := max(keyLen, uint32(64))
	return &Argon2id{
		params:         p,
		saltLength:     saltLen,
		keyLength:      keyLen,
		maxMemory:      maxMem,
		maxIterations:  maxIter,
		maxParallelism: maxPar,
		maxSaltLength:  maxSalt,
		maxKeyLength:   maxKey,
		maxEncodedLen:  128 + 2*int(maxSalt+maxKey),
		slots:          make(chan struct{}, maxConc),
		queue:          make(chan struct{}, maxQueue),
	}, nil
}

// acquire takes a hashing slot, waiting in the bounded queue when all slots
// are busy. Callers release the slot with release.
func (a *Argon2id) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case a.slots <- struct{}{}:
		return nil
	default:
	}
	select {
	case a.queue <- struct{}{}:
	default:
		return ErrUnavailable
	}
	defer func() { <-a.queue }()
	select {
	case a.slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			a.release()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Argon2id) release() { <-a.slots }

// Hash derives an encoded Argon2id hash using the configured work factors.
func (a *Argon2id) Hash(ctx context.Context, password string) (string, error) {
	if err := a.acquire(ctx); err != nil {
		return "", err
	}
	defer a.release()
	p := a.params
	salt := make([]byte, a.saltLength)
	rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, p.iterations, p.memory, p.parallelism, a.keyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		p.memory, p.iterations, p.parallelism,
		phcBase64.EncodeToString(salt), phcBase64.EncodeToString(key)), nil
}

// Verify checks password against an encoded Argon2id hash whose size and work
// factors stay within the configured bounds. Salt and derived key lengths are
// capped at max(SaltLength, 64) and max(KeyLength, 64) bytes. A malformed or
// out-of-bounds hash returns ErrUnavailable.
func (a *Argon2id) Verify(ctx context.Context, password, encodedHash string) (bool, error) {
	p, salt, key, ok := a.decode(encodedHash)
	if !ok {
		return false, ErrUnavailable
	}
	if err := a.acquire(ctx); err != nil {
		return false, err
	}
	defer a.release()
	got := argon2.IDKey([]byte(password), salt, p.iterations, p.memory, p.parallelism, uint32(len(key)))
	return subtle.ConstantTimeCompare(got, key) == 1, nil
}

// decode parses a canonical PHC string and checks it against a's bounds.
func (a *Argon2id) decode(encoded string) (p argon2Params, salt, key []byte, ok bool) {
	if len(encoded) > a.maxEncodedLen {
		return p, nil, nil, false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return p, nil, nil, false
	}
	m, t, par, ok := parsePHCParams(parts[3])
	if !ok {
		return p, nil, nil, false
	}
	p = argon2Params{memory: m, iterations: t, parallelism: par}
	salt, saltOK := decodePHCBase64(parts[4])
	key, keyOK := decodePHCBase64(parts[5])
	if !saltOK || !keyOK ||
		p.memory > a.maxMemory || p.iterations == 0 || p.iterations > a.maxIterations ||
		p.parallelism == 0 || p.parallelism > a.maxParallelism ||
		p.memory < uint32(8)*uint32(p.parallelism) ||
		len(salt) < 8 || uint32(len(salt)) > a.maxSaltLength ||
		len(key) < 16 || uint32(len(key)) > a.maxKeyLength {
		return p, nil, nil, false
	}
	return p, salt, key, true
}

// parsePHCParams parses exactly "m=M,t=T,p=P" with canonical decimals.
func parsePHCParams(s string) (m, t uint32, p uint8, ok bool) {
	f := strings.Split(s, ",")
	if len(f) != 3 {
		return 0, 0, 0, false
	}
	mv, mOK := parsePHCField(f[0], "m=", 32)
	tv, tOK := parsePHCField(f[1], "t=", 32)
	pv, pOK := parsePHCField(f[2], "p=", 8)
	return uint32(mv), uint32(tv), uint8(pv), mOK && tOK && pOK
}

func parsePHCField(s, name string, bits int) (uint64, bool) {
	digits, ok := strings.CutPrefix(s, name)
	if !ok {
		return 0, false
	}
	return parseCanonicalUint(digits, bits)
}

// decodePHCBase64 decodes unpadded standard base64 with zero trailing bits.
// The length check rejects the CR and LF bytes the decoder skips.
func decodePHCBase64(s string) ([]byte, bool) {
	b, err := phcBase64.DecodeString(s)
	return b, err == nil && len(s) == phcBase64.EncodedLen(len(b))
}
