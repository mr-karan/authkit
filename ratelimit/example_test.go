package ratelimit_test

import (
	"context"
	"fmt"
	"time"

	"github.com/mr-karan/authkit/ratelimit"
)

func ExampleNewMemory() {
	now := time.Unix(1800000000, 0)
	limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{
		Now: func() time.Time { return now },
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	for range 3 {
		allowed, retryAfter, err := limiter.Allow(context.Background(), "client-1", 2, time.Minute)
		fmt.Println(allowed, retryAfter, err)
	}
	// Output:
	// true 0s <nil>
	// true 0s <nil>
	// false 1m0s <nil>
}
