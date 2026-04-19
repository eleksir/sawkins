package dnscache

import (
	"fmt"
	"testing"
	"time"
)

// shardIndexOf resolves the owning shard index without importing unsafe.
func shardIndexOf(c *Cache, host string) int {
	shard := c.shard(host)

	for i := range c.shards {
		if &c.shards[i] == shard {
			return i
		}
	}

	return -1
}

// TestShardIndexRangeAndStability checks the mask/modulo split: every index is in range for
// power-of-two and non-power-of-two shard counts, and the mapping is deterministic.
func TestShardIndexRangeAndStability(t *testing.T) {
	t.Parallel()

	counts := []int{1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 64}

	for _, shards := range counts {
		t.Run(fmt.Sprintf("shards_%d", shards), func(t *testing.T) {
			t.Parallel()

			c := New(Config{
				Shards:    shards,
				MaxLen:    4 * shards,
				MinTTL:    time.Minute,
				MaxTTL:    time.Hour,
				NegTTL:    time.Minute,
				NoCleanup: true,
			})
			t.Cleanup(func() { _ = c.Close() })

			first := shardIndexOf(c, "stable.example.com")
			if first < 0 || first >= shards {
				t.Fatalf("shard index %d out of range [0,%d)", first, shards)
			}

			if again := shardIndexOf(c, "stable.example.com"); again != first {
				t.Fatalf("shard index changed: %d then %d", first, again)
			}

			for i := range 500 {
				host := fmt.Sprintf("host-%d.example", i)

				if idx := shardIndexOf(c, host); idx < 0 || idx >= shards {
					t.Fatalf("host %q index %d out of range [0,%d)", host, idx, shards)
				}
			}
		})
	}
}
