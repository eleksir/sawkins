package dnscache

import (
	"testing"
	"time"
)

// TestSetNegative_ZeroCapStoresNothing covers F-153: with NegTTL disabled (0), the negative TTL clamp
// produces zero, so the entry would be stored already expired and grow the shard index. Nothing may
// be stored in that case.
func TestSetNegative_ZeroCapStoresNothing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		set  func(c *Cache)
	}{
		{name: "nxdomain", set: func(c *Cache) { c.SetNegative("example.com", true, false, time.Minute) }},
		{name: "servfail", set: func(c *Cache) { c.SetNegative("example.com", false, true, time.Minute) }},
		{name: "nodata", set: func(c *Cache) { c.SetNoData("example.com", time.Minute) }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := New(Config{Shards: 1, MaxLen: 4, NegTTL: 0, NoCleanup: true})

			tc.set(c)

			shard := &c.shards[0]

			shard.mu.RLock()
			stored := len(shard.cache)
			indexed := len(shard.index)
			shard.mu.RUnlock()

			if stored != 0 || indexed != 0 {
				t.Fatalf("NegTTL=0 stored %d entries / %d index rows, want 0/0", stored, indexed)
			}
		})
	}
}

// TestSetNegative_PositiveCapStores is the control: a positive cap still stores the entry.
func TestSetNegative_PositiveCapStores(t *testing.T) {
	t.Parallel()

	c := New(Config{Shards: 1, MaxLen: 4, NegTTL: time.Minute, NoCleanup: true})

	c.SetNegative("example.com", true, false, time.Hour)

	shard := &c.shards[0]

	shard.mu.RLock()
	stored := len(shard.cache)
	shard.mu.RUnlock()

	if stored != 1 {
		t.Fatalf("NegTTL>0 stored %d entries, want 1", stored)
	}
}
