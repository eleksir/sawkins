package dnsclient

import (
	"context"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnscache"
)

const benchHitHost = "service-0.cache.example.com"

var benchClientAddrs = []net.IP{
	net.ParseIP("192.0.2.1"),
	net.ParseIP("192.0.2.2"),
	net.ParseIP("2001:db8::1"),
	net.ParseIP("2001:db8::2"),
}

// newBenchHitResolver builds a resolver whose only populated dependency is the cache, so a hit never
// reaches the composite chain.
func newBenchHitResolver(b *testing.B, mode ResolveMode) *Resolver {
	b.Helper()

	cache := dnscache.New(dnscache.Config{
		Shards:    16,
		MaxLen:    10000,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})

	b.Cleanup(func() {
		_ = cache.Close()
	})

	cache.Set(benchHitHost, benchClientAddrs, 10*time.Minute)

	return &Resolver{
		Cache:  cache,
		config: Config{ResolveMode: mode},
	}
}

// BenchmarkResolveCacheHit measures the dnsclient cache-hit path, including key normalization, the
// cache lookup, and family filtering, per resolve mode.
func BenchmarkResolveCacheHit(b *testing.B) {
	modes := []struct {
		name string
		mode ResolveMode
	}{
		{name: "ipv4_first", mode: ResolveIPv4First},
		{name: "ipv6_first", mode: ResolveIPv6First},
		{name: "ipv4_only", mode: ResolveIPv4},
		{name: "ipv6_only", mode: ResolveIPv6},
	}

	for _, tc := range modes {
		b.Run(tc.name, func(b *testing.B) {
			r := newBenchHitResolver(b, tc.mode)

			b.ReportAllocs()
			b.ResetTimer()

			for b.Loop() {
				if _, err := r.Resolve(context.Background(), benchHitHost); err != nil {
					b.Fatalf("Resolve(%q): %v", benchHitHost, err)
				}
			}
		})
	}
}

// BenchmarkFilterIPs measures the family partition alone for each result shape and mode.
func BenchmarkFilterIPs(b *testing.B) {
	shapes := []struct {
		name  string
		addrs []net.IP
	}{
		{name: "mixed", addrs: benchClientAddrs},
		{name: "ipv4_only", addrs: benchClientAddrs[:2]},
		{name: "ipv6_only", addrs: benchClientAddrs[2:]},
	}

	modes := []struct {
		name string
		mode ResolveMode
	}{
		{name: "ipv4_first", mode: ResolveIPv4First},
		{name: "ipv6_first", mode: ResolveIPv6First},
		{name: "ipv4_only", mode: ResolveIPv4},
		{name: "ipv6_only", mode: ResolveIPv6},
	}

	r := &Resolver{config: Config{ResolveMode: ResolveIPv4First}}

	for _, shape := range shapes {
		for _, tc := range modes {
			b.Run(shape.name+"/"+tc.name, func(b *testing.B) {
				r.config.ResolveMode = tc.mode

				b.ReportAllocs()
				b.ResetTimer()

				for b.Loop() {
					_ = r.filterIPs(shape.addrs)
				}
			})
		}
	}
}
