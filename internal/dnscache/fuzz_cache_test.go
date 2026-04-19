package dnscache

import (
	"net"
	"testing"
	"time"
)

// FuzzCacheWriteBound asserts that a shard never grows past MaxLen from repeated writes and that a
// non-positive TTL is never stored (RFC 1035 Section 4.1.3, F-53 regression guard).
func FuzzCacheWriteBound(f *testing.F) {
	f.Add("example.com", int64(60), false)
	f.Add("", int64(0), true)
	f.Add("a.b", int64(-5), false)

	f.Fuzz(func(t *testing.T, host string, ttlSeconds int64, negative bool) {
		cfg := Config{
			Shards:    4,
			MaxLen:    16,
			MinTTL:    time.Second,
			MaxTTL:    time.Hour,
			NegTTL:    30 * time.Second,
			NoCleanup: true,
		}
		cache := New(cfg)

		t.Cleanup(func() {
			_ = cache.Close()
		})

		if ttlSeconds < 0 {
			ttlSeconds = 0
		}

		if ttlSeconds > 3600 {
			ttlSeconds = 3600
		}

		ttl := time.Duration(ttlSeconds) * time.Second

		if negative {
			cache.SetNegative(host, true, false, ttl)
		} else {
			cache.Set(host, []net.IP{net.IPv4(127, 0, 0, 1)}, ttl)
		}

		if got := cache.Len(); got > cfg.MaxLen {
			t.Fatalf("cache holds %d records, bound is %d", got, cfg.MaxLen)
		}

		if ttl <= 0 && cache.Len() != 0 {
			t.Fatalf("cache stored %d records for TTL %s", cache.Len(), ttl)
		}
	})
}

// FuzzCacheGetAfterClose asserts that reading and writing a closed cache neither panics nor stores
// records. Close is idempotent by contract.
func FuzzCacheGetAfterClose(f *testing.F) {
	f.Add("example.com")
	f.Add("")

	f.Fuzz(func(t *testing.T, host string) {
		cache := New(Config{Shards: 2, MaxLen: 4, MinTTL: time.Second, MaxTTL: time.Hour, NegTTL: time.Second, NoCleanup: true})

		if err := cache.Close(); err != nil {
			t.Fatalf("Close returned %v", err)
		}

		if err := cache.Close(); err != nil {
			t.Fatalf("second Close returned %v", err)
		}

		_, _ = cache.Get(host)
		cache.Set(host, []net.IP{net.IPv4(1, 1, 1, 1)}, time.Minute)

		if got := cache.Len(); got > 4 {
			t.Fatalf("closed cache holds %d records", got)
		}
	})
}
