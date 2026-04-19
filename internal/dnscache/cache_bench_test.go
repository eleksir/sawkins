package dnscache

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	benchShardCount = 16
	benchMaxLen     = 10000
	benchHostCount  = 1000
)

var (
	benchAddresses = []net.IP{
		net.ParseIP("192.0.2.1"),
		net.ParseIP("192.0.2.2"),
		net.ParseIP("2001:db8::1"),
	}

	benchShardSink *cacheShard
)

// newBenchCache returns a cache with background cleanup disabled so every run measures only the
// operation under test.
func newBenchCache(b *testing.B, shards, maxLen int) *Cache {
	b.Helper()

	c := New(Config{
		Shards:    shards,
		MaxLen:    maxLen,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})

	b.Cleanup(func() {
		_ = c.Close()
	})

	return c
}

// benchHost returns a distinct, realistic hostname for index i.
func benchHost(i int) string {
	return "service-" + strconv.Itoa(i) + ".cache.example.com"
}

// benchFreshHosts precomputes hostnames long enough to keep every insertion distinct while the shard
// is at its bound, so the timed loop does not measure string construction.
func benchFreshHosts(n int) []string {
	hosts := make([]string, n)

	for i := range hosts {
		hosts[i] = "fresh-" + strconv.Itoa(i) + ".cache.example.com"
	}

	return hosts
}

// BenchmarkCacheGetHit measures a cache hit with an already-lowercase key (the steadier production
// shape: dnsclient lowercases before calling Get).
func BenchmarkCacheGetHit(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)

	hosts := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
		c.Set(hosts[i], benchAddresses, 10*time.Minute)
	}

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		host := hosts[i%len(hosts)]

		if _, err := c.Get(host); err != nil {
			b.Fatalf("Get(%q): %v", host, err)
		}
	}
}

// BenchmarkCacheGetHitCoarse measures a hit on a cache with the refresh worker running, so the
// shared-clock fast path is available (the production shape: dnsclient leaves NoCleanup false).
func BenchmarkCacheGetHitCoarse(b *testing.B) {
	c := New(Config{
		Shards: benchShardCount,
		MaxLen: benchMaxLen,
		MinTTL: time.Minute,
		MaxTTL: time.Hour,
		NegTTL: time.Minute,
	})

	b.Cleanup(func() {
		_ = c.Close()
	})

	hosts := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
		c.Set(hosts[i], benchAddresses, 10*time.Minute)
	}

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		host := hosts[i%len(hosts)]

		if _, err := c.Get(host); err != nil {
			b.Fatalf("Get(%q): %v", host, err)
		}
	}
}

// BenchmarkCacheGetHitNormalized measures the hit path with an already-lowercase key, skipping the
// case-folding scan the public Get performs.
func BenchmarkCacheGetHitNormalized(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)

	hosts := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
		c.Set(hosts[i], benchAddresses, 10*time.Minute)
	}

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		host := hosts[i%len(hosts)]

		if _, err := c.GetNormalized(host); err != nil {
			b.Fatalf("GetNormalized(%q): %v", host, err)
		}
	}
}

// BenchmarkCacheGetHitNormalizedCoarse is the production read shape: the caller has already
// lowercased the key and the refresh worker supplies the clock snapshot.
func BenchmarkCacheGetHitNormalizedCoarse(b *testing.B) {
	c := New(Config{
		Shards: benchShardCount,
		MaxLen: benchMaxLen,
		MinTTL: time.Minute,
		MaxTTL: time.Hour,
		NegTTL: time.Minute,
	})

	b.Cleanup(func() {
		_ = c.Close()
	})

	hosts := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
		c.Set(hosts[i], benchAddresses, 10*time.Minute)
	}

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		host := hosts[i%len(hosts)]

		if _, err := c.GetNormalized(host); err != nil {
			b.Fatalf("GetNormalized(%q): %v", host, err)
		}
	}
}

// BenchmarkCacheGetHitMixedCase measures a cache hit when the caller passes an upper-case key, so
// Get performs the case-folding allocation.
func BenchmarkCacheGetHitMixedCase(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)

	hosts := make([]string, benchHostCount)
	queries := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
		queries[i] = strings.ToUpper(hosts[i])
		c.Set(hosts[i], benchAddresses, 10*time.Minute)
	}

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		host := queries[i%len(queries)]

		if _, err := c.Get(host); err != nil {
			b.Fatalf("Get(%q): %v", host, err)
		}
	}
}

// BenchmarkCacheGetMiss measures a lookup for an absent host.
func BenchmarkCacheGetMiss(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)

	hosts := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
	}

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		host := hosts[i%len(hosts)]

		if _, err := c.Get(host); !errors.Is(err, ErrCacheMiss) {
			b.Fatalf("Get(%q) error = %v, want ErrCacheMiss", host, err)
		}
	}
}

// BenchmarkCacheGetParallel measures read scaling across shards under concurrent load.
func BenchmarkCacheGetParallel(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)

	hosts := make([]string, benchHostCount)

	for i := range hosts {
		hosts[i] = benchHost(i)
		c.Set(hosts[i], benchAddresses, 10*time.Minute)
	}

	b.ReportAllocs()

	b.RunParallel(func(pb *testing.PB) {
		i := 0

		for pb.Next() {
			host := hosts[i%len(hosts)]

			if _, err := c.Get(host); err != nil {
				b.Errorf("Get(%q): %v", host, err)

				return
			}

			i++
		}
	})
}

// BenchmarkCacheSetExisting measures an overwrite of an existing host: no index append and no
// capacity check tripping.
func BenchmarkCacheSetExisting(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)
	host := benchHost(0)

	c.Set(host, benchAddresses, 10*time.Minute)

	b.ReportAllocs()

	for b.Loop() {
		c.Set(host, benchAddresses, 10*time.Minute)
	}
}

// BenchmarkCacheSetAtCapacity measures a new-host write while the shard is at its bound, so every
// iteration runs the bounded eviction path.
func BenchmarkCacheSetAtCapacity(b *testing.B) {
	const (
		shards = 1
		maxLen = 1024
	)

	c := newBenchCache(b, shards, maxLen)

	for i := range maxLen {
		c.Set(benchHost(i), benchAddresses, 10*time.Minute)
	}

	hosts := benchFreshHosts(8 * maxLen)

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		c.Set(hosts[i%len(hosts)], benchAddresses, 10*time.Minute)
	}
}

// BenchmarkCacheSetNegativeAtCapacity measures a new-host negative write at the shard bound.
func BenchmarkCacheSetNegativeAtCapacity(b *testing.B) {
	const (
		shards = 1
		maxLen = 1024
	)

	c := newBenchCache(b, shards, maxLen)

	for i := range maxLen {
		c.Set(benchHost(i), benchAddresses, 10*time.Minute)
	}

	hosts := benchFreshHosts(8 * maxLen)

	b.ReportAllocs()

	for i := 0; b.Loop(); i++ {
		c.SetNegative(hosts[i%len(hosts)], true, false, 10*time.Minute)
	}
}

// BenchmarkCacheShard measures the shard index computation in isolation.
func BenchmarkCacheShard(b *testing.B) {
	c := newBenchCache(b, benchShardCount, benchMaxLen)
	host := "service-42.cache.example.com"

	b.ReportAllocs()

	for b.Loop() {
		benchShardSink = c.shard(host)
	}
}
