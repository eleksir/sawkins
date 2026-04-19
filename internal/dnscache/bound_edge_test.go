package dnscache

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// TestCache_BoundAtOneRecordPerShard covers F-53: with MaxLen == Shards every shard may hold exactly
// one record; the write path must still evict, not disable eviction because the bound becomes zero.
func TestCache_BoundAtOneRecordPerShard(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards:    16,
		MaxLen:    16,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	ip := net.ParseIP("192.0.2.1").To4()

	for i := range 1000 {
		c.Set(fmt.Sprintf("host-%d.example", i), []net.IP{ip}, time.Minute)
	}

	if got := c.Len(); got > 16 {
		t.Fatalf("positive writes: Len() = %d, want at most 16", got)
	}

	for i := range 1000 {
		c.SetNegative(fmt.Sprintf("negative-%d.example", i), true, false, time.Minute)
	}

	if got := c.Len(); got > 16 {
		t.Fatalf("negative writes: Len() = %d, want at most 16", got)
	}
}
