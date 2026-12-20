package account

import (
	"cmp"
	"context"
	"errors"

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
// key, MaxMemory equal to Memory, and MaxConcurrent 2.
type Argon2idConfig struct {
	Memory        uint32
	Iterations    uint32
	Parallelism   uint8
	SaltLength    uint32
	KeyLength     uint32
	MaxMemory     uint32 // upper bound accepted when verifying existing hashes
	MaxConcurrent int
}

// Argon2id is a concurrency-bounded Argon2id PasswordHasher.
type Argon2id struct {
	params         argon2id.Params
	maxMemory      uint32
	maxIterations  uint32
	maxParallelism uint8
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
	maxConc := cfg.MaxConcurrent
	if maxConc == 0 {
		maxConc = 2
	}
	if maxConc < 0 || p.Memory < uint32(8)*uint32(p.Parallelism) || p.SaltLength < 8 || p.KeyLength < 16 || maxMem < p.Memory {
		return nil, errors.New("account: invalid Argon2id configuration")
	}
	maxPar := max(p.Parallelism*4, 16)
	if p.Parallelism > 63 {
		maxPar = p.Parallelism
	}
	return &Argon2id{
		params:         p,
		maxMemory:      maxMem,
		maxIterations:  max(p.Iterations*4, 16),
		maxParallelism: maxPar,
		slots:          make(chan struct{}, maxConc),
	}, nil
}

// Hash derives an encoded Argon2id hash using the configured work factors.
func (a *Argon2id) Hash(ctx context.Context, password string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", ErrUnavailable
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return "", ErrUnavailable
	}
	h, err := argon2id.CreateHash(password, &a.params)
	if err != nil {
		return "", ErrUnavailable
	}
	return h, nil
}

// Verify checks password against an encoded Argon2id hash whose work factors
// stay within the configured bounds.
func (a *Argon2id) Verify(ctx context.Context, password, encodedHash string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, ErrUnavailable
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return false, ErrUnavailable
	}
	p, salt, key, err := argon2id.DecodeHash(encodedHash)
	if err != nil || p.Memory == 0 || p.Memory > a.maxMemory ||
		p.Iterations == 0 || p.Iterations > a.maxIterations ||
		p.Parallelism == 0 || p.Parallelism > a.maxParallelism ||
		len(salt) < 8 || len(key) < 16 {
		return false, ErrUnavailable
	}
	ok, err := argon2id.ComparePasswordAndHash(password, encodedHash)
	if err != nil {
		return false, ErrUnavailable
	}
	return ok, nil
}
