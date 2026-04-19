package dnscache

import (
	"fmt"
	"testing"
	"time"
)

// TestEvictionBound pins the reclaimed batch for representative shard bounds.
func TestEvictionBound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		maxLen int
		want   int
	}{
		{name: "zero", maxLen: 0, want: 0},
		{name: "one", maxLen: 1, want: 0},
		{name: "two", maxLen: 2, want: 1},
		{name: "three", maxLen: 3, want: 2},
		{name: "seven", maxLen: 7, want: 6},
		{name: "eight", maxLen: 8, want: 7},
		{name: "nine", maxLen: 9, want: 8},
		{name: "sixteen", maxLen: 16, want: 14},
		{name: "default_shard", maxLen: 625, want: 547},
		{name: "large", maxLen: 1024, want: 896},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := evictionBound(tc.maxLen); got != tc.want {
				t.Fatalf("evictionBound(%d) = %d, want %d", tc.maxLen, got, tc.want)
			}
		})
	}
}

// TestCache_BatchEvictionLeavesHeadroom checks that one capacity write reclaims a batch and the
// following writes fit in that headroom without another eviction scan.
func TestCache_BatchEvictionLeavesHeadroom(t *testing.T) {
	t.Parallel()

	const maxLen = 1024

	c := New(Config{
		Shards:    1,
		MaxLen:    maxLen,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	for i := range maxLen {
		c.Set(fmt.Sprintf("host-%04d.example", i), nil, time.Minute)
	}

	shard := &c.shards[0]

	c.Set("overflow-one.example", nil, time.Minute)

	want := maxLen - maxLen/evictBatchDivisor + 1

	shard.mu.RLock()
	afterFirst := len(shard.index)
	shard.mu.RUnlock()

	if afterFirst != want {
		t.Fatalf("after one capacity write len(index) = %d, want %d (batch=%d)", afterFirst, want, maxLen/evictBatchDivisor)
	}

	c.Set("overflow-two.example", nil, time.Minute)

	shard.mu.RLock()
	afterSecond := len(shard.index)
	shard.mu.RUnlock()

	if afterSecond != want+1 {
		t.Fatalf("second write len(index) = %d, want %d (no second eviction)", afterSecond, want+1)
	}

	if got := c.Len(); got > maxLen {
		t.Fatalf("Len() = %d, want at most %d", got, maxLen)
	}
}
