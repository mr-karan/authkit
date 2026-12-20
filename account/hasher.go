package account

import (
	"cmp"
	"context"
	"errors"
	"math"

	"github.com/alexedwards/argon2id"
)

// PasswordHasher hashes and verifies local account passwords. Implementations
// must bound concurrent work, honor context cancellation, and return
// ErrUnavailable on capacity exhaustion.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, encodedHash string) (bool, error)
}

// Argon2idConfig configures the default Argon2id hasher. Zero fields use safe
// defaults: 64 MiB memory, 3 iterations, parallelism 2, 16-byte salt, 32-byte
// key, MaxMemory equal to Memory, MaxIterations equal to max(4*Iterations, 16),
// MaxParallelism equal to max(4*Parallelism, 16), and MaxConcurrent 2.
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
}

// Argon2id is a concurrency-bounded Argon2id PasswordHasher.
type Argon2id struct {
	params         argon2id.Params
	maxMemory      uint32
	maxIterations  uint32
	maxParallelism uint8
	maxSaltLength  uint32
	maxKeyLength   uint32
	maxEncodedLen  int
	slots          chan struct{}
}

// NewArgon2id validates cfg and returns a PasswordHasher.
func NewArgon2id(cfg Argon2idConfig) (*Argon2id, error) {
	p := argon2id.Params{
		Memory:      cmp.Or(cfg.Memory, uint32(64*1024)),
		Iterations:  cmp.Or(cfg.Iterations, uint32(3)),
		Parallelism: cmp.Or(cfg.Parallelism, uint8(2)),
		SaltLength:  cmp.Or(cfg.SaltLength, uint32(16)),
		KeyLength:   cmp.Or(cfg.KeyLength, uint32(32)),
	}
	maxMem := cmp.Or(cfg.MaxMemory, p.Memory)
	maxIter := cfg.MaxIterations
	if maxIter == 0 {
		maxIter = uint32(min(max(uint64(p.Iterations)*4, 16), uint64(math.MaxUint32)))
	}
	maxPar := cfg.MaxParallelism
	if maxPar == 0 {
		maxPar = uint8(min(max(uint64(p.Parallelism)*4, 16), uint64(math.MaxUint8)))
	}
	maxConc := cfg.MaxConcurrent
	if maxConc == 0 {
		maxConc = 2
	}
	if maxConc < 0 || p.Memory < uint32(8)*uint32(p.Parallelism) ||
		p.SaltLength < 8 || p.SaltLength > 1024 ||
		p.KeyLength < 16 || p.KeyLength > 1024 ||
		maxMem < p.Memory || maxIter < p.Iterations || maxPar < p.Parallelism {
		return nil, errors.New("account: invalid Argon2id configuration")
	}
	maxSalt := max(p.SaltLength, uint32(64))
	maxKey := max(p.KeyLength, uint32(64))
	return &Argon2id{
		params:         p,
		maxMemory:      maxMem,
		maxIterations:  maxIter,
		maxParallelism: maxPar,
		maxSaltLength:  maxSalt,
		maxKeyLength:   maxKey,
		maxEncodedLen:  128 + 2*int(maxSalt+maxKey),
		slots:          make(chan struct{}, maxConc),
	}, nil
}

func (a *Argon2id) acquire(ctx context.Context) (func(), error) {
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	select {
	case a.slots <- struct{}{}:
		return func() { <-a.slots }, nil
	default:
		return nil, ErrUnavailable
	}
}

// Hash derives an encoded Argon2id hash using the configured work factors.
func (a *Argon2id) Hash(ctx context.Context, password string) (string, error) {
	release, err := a.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	h, err := argon2id.CreateHash(password, &a.params)
	if err != nil {
		return "", ErrUnavailable
	}
	return h, nil
}

// Verify checks password against an encoded Argon2id hash whose size and work
// factors stay within the configured bounds. Salt and derived key lengths are
// capped at max(SaltLength, 64) and max(KeyLength, 64) bytes.
func (a *Argon2id) Verify(ctx context.Context, password, encodedHash string) (bool, error) {
	release, err := a.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	if len(encodedHash) == 0 || len(encodedHash) > a.maxEncodedLen {
		return false, ErrUnavailable
	}
	p, salt, key, err := argon2id.DecodeHash(encodedHash)
	if err != nil || p.Memory == 0 || p.Memory > a.maxMemory ||
		p.Iterations == 0 || p.Iterations > a.maxIterations ||
		p.Parallelism == 0 || p.Parallelism > a.maxParallelism ||
		p.Memory < uint32(8)*uint32(p.Parallelism) ||
		len(salt) < 8 || uint32(len(salt)) > a.maxSaltLength ||
		len(key) < 16 || uint32(len(key)) > a.maxKeyLength {
		return false, ErrUnavailable
	}
	ok, err := argon2id.ComparePasswordAndHash(password, encodedHash)
	if err != nil {
		return false, ErrUnavailable
	}
	return ok, nil
}
