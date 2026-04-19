package dnscache

import (
	"fmt"
	"testing"
	"time"
)

// TestCacheSize_IsTotalAcrossShards pins the unit of Config.MaxLen (F-79): the value bounds the whole
// cache, not each shard, even though the per-shard eviction divides it.
func TestCacheSize_IsTotalAcrossShards(t *testing.T) {
	t.Parallel()

	const (
		shards = 4
		maxLen = 40
	)

	c := New(Config{
		Shards:    shards,
		MaxLen:    maxLen,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})

	t.Cleanup(func() { _ = c.Close() })

	for i := range 10 * maxLen {
		c.Set(fmt.Sprintf("host-%03d.example", i), nil, time.Minute)
	}

	if got := c.Len(); got > maxLen {
		t.Fatalf("cache holds %d records, want at most MaxLen=%d across %d shards", got, maxLen, shards)
	}

	t.Logf("cache holds %d of a %d-record total bound across %d shards", c.Len(), maxLen, shards)
}
