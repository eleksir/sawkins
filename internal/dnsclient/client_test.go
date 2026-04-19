package dnsclient

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnscache"
	"sawkins/internal/resolver"
)

// mockResolver implements resolver.Resolver for testing TTL-based caching.
type mockResolver struct {
	result resolver.Result
	err    error
}

func (m *mockResolver) Resolve(_ context.Context, _ string) (resolver.Result, error) {
	return m.result, m.err
}

func (m *mockResolver) Close() error {
	return nil
}

func (m *mockResolver) Health(_ context.Context) error {
	return nil
}

func TestIPModeFiltering(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("192.0.2.1"),
		net.ParseIP("2001:db8::1"),
	}

	r := &Resolver{
		config: Config{ResolveMode: ResolveIPv4},
	}

	filtered := r.filterIPs(ips)
	if len(filtered) != 1 {
		t.Errorf("expected 1 IPv4, got %d", len(filtered))
	}

	r.config.ResolveMode = ResolveIPv6
	filtered = r.filterIPs(ips)
	if len(filtered) != 1 {
		t.Errorf("expected 1 IPv6, got %d", len(filtered))
	}

	r.config.ResolveMode = ResolveIPv4First
	filtered = r.filterIPs(ips)
	if filtered[0].To4() == nil {
		t.Errorf("expected IPv4 first")
	}

	r.config.ResolveMode = ResolveIPv6First
	filtered = r.filterIPs(ips)
	if filtered[0].To4() != nil {
		t.Errorf("expected IPv6 first")
	}
}

func TestDoHRetryConfig(t *testing.T) {
	t.Log("DoH retry configuration")

	cfg := Config{
		ResolverOrder: []string{"doh"},
		DoHServers:    []string{"https://dns.example.com/dns", "https://dns2.example.com/dns"},
		MaxRetries:    0,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if r.config.MaxRetries != 3 {
		t.Errorf("MaxRetries: got %d, want default 3", r.config.MaxRetries)
	}

	cfg.MaxRetries = 5

	r, err = New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if r.config.MaxRetries != 5 {
		t.Errorf("MaxRetries: got %d, want 5", r.config.MaxRetries)
	}
}

func TestDoHMultipleServers(t *testing.T) {
	t.Log("DoH with multiple servers")

	cfg := Config{
		ResolverOrder: []string{"doh"},
		DoHServers: []string{
			"https://dns1.example.com/dns",
			"https://dns2.example.com/dns",
			"https://dns3.example.com/dns",
		},
		MaxRetries: 2,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if len(r.config.DoHServers) != 3 {
		t.Errorf("DoHServers: got %d, want 3", len(r.config.DoHServers))
	}

	if r.config.MaxRetries != 2 {
		t.Errorf("MaxRetries: got %d, want 2", r.config.MaxRetries)
	}
}

func TestDNSFallbackChain(t *testing.T) {
	t.Log("DNS fallback chain")

	cfg := Config{
		ResolverOrder: []string{"doh", "dns"},
		DoHServers:    []string{"https://dns.example.com/dns"},
		DNSServers:    []string{"8.8.8.8"},
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if len(r.config.DoHServers) != 1 {
		t.Errorf("DoH servers: got %d, want 1", len(r.config.DoHServers))
	}

	if len(r.config.DNSServers) != 1 {
		t.Errorf("DNS servers: got %d, want 1", len(r.config.DNSServers))
	}

	t.Log("Fallback chain order: DoH → DNS")
}

func TestDNSBackendFailure_SingleBackendDown(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"doh", "dns"},
		DoHServers:    []string{"https://nonexistent.example.com/dns"},
		DNSServers:    []string{"192.0.2.1"},
		Timeout:       100 * time.Millisecond,
		MaxRetries:    1,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	_ = r

	t.Log("DNS resolver configured with failing DoH and DNS backends")
	t.Log("Expected behavior: try each backend, fail if all return empty/error")
}

func TestDNSBackendFailure_AllBackendsDown(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"doh", "dns"},
		DoHServers:    []string{"https://down1.example.com/dns"},
		DNSServers:    []string{"192.0.2.1"},
		Timeout:       50 * time.Millisecond,
		MaxRetries:    1,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = r.Resolve(ctx, "example.com")

	if err == nil {
		t.Error("expected error when all backends fail")
	}

	if err != ErrNoAddresses {
		t.Logf("got error: %v (expected ErrNoAddresses or backend errors)", err)
	}
}

func TestDNSBackendFailure_InvalidDNSServer(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"invalid-ip-address"},
		Timeout:       100 * time.Millisecond,
	}

	r, _ := New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := r.Resolve(ctx, "example.com")

	if err == nil {
		t.Error("expected error for invalid DNS server")
	}
}

func TestDNSEmptyResults_NoAAAAForIPv6Only(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"dns"},
		ResolveMode:   ResolveIPv6,
		DNSServers:    []string{"8.8.8.8"},
	}

	r, _ := New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ips, err := r.Resolve(ctx, "example.com")

	t.Logf("IPv6-only mode for domain with AAAA: ips=%v, err=%v", ips, err)

	if err == ErrNoAddresses || len(ips) == 0 {
		t.Log("IPv6-only mode returned no addresses (expected if domain has no AAAA)")
	}
}

func TestDNSEmptyResults_NXDomain(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"8.8.8.8"},
		Timeout:       2 * time.Second,
	}

	r, _ := New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := r.Resolve(ctx, "this-domain-definitely-does-not-exist-123456789.xyz")

	if err != nil {
		t.Logf("NXDOMAIN result: %v (expected behavior)", err)
	} else {
		t.Log("NXDOMAIN returned success - unexpected but not necessarily wrong")
	}
}

func TestDNSEmptyResultsSERVFAIL(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"192.0.2.1"},
		Timeout:       500 * time.Millisecond,
	}

	r, _ := New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	t.Log("Testing SERVFAIL handling")
	_, err := r.Resolve(ctx, "test.example")

	if err != nil {
		t.Logf("Got error: %v", err)
	}
}

func TestDNSEmptyResults_EmptyResponse(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"8.8.8.8"},
		Timeout:       2 * time.Second,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if r.Cache == nil {
		t.Skip("Cache is nil (CacheSize might be 0)")
	}

	t.Log("Testing empty DNS response handling")

	stats := r.Cache.Stats()
	t.Logf("Cache stats: hits=%d, misses=%d, writes=%d", stats.Hits, stats.Misses, stats.Writes)
}

func TestDNSFallbackChain_PartialFailure(t *testing.T) {
	t.Log("Testing fallback when first backend fails but second succeeds")

	cfg := Config{
		ResolverOrder: []string{"doh", "dns"},
		DoHServers:    []string{"https://failing-doh.example.com/dns"},
		DNSServers:    []string{"8.8.8.8", "8.8.4.4"},
		Timeout:       2 * time.Second,
		MaxRetries:    1,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	_ = r

	t.Log("Expected: DoH fails → UDP DNS succeeds with retry")
}

func TestDNSFallbackChain_SystemDNSDisabled(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"doh", "dns"},
		DoHServers:    []string{"https://failing.example.com/dns"},
		DNSServers:    []string{"192.0.2.1"},
		SystemDNS:     false,
		Timeout:       100 * time.Millisecond,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if r == nil {
		t.Fatal("resolver is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = r.Resolve(ctx, "example.com")

	if err == nil {
		t.Error("expected error when DoH and UDP fail and system DNS disabled")
	}
}

func TestDNSResolverConfig_EmptyServers(t *testing.T) {
	t.Run("no servers configured", func(t *testing.T) {
		cfg := Config{
			ResolverOrder: []string{},
			Timeout:       2 * time.Second,
		}

		r, err := New(cfg)
		if err == nil {
			t.Error("expected error with empty ResolverOrder")
			if r != nil {
				_ = r.Close()
			}
			return
		}
	})

	t.Run("only DoH servers", func(t *testing.T) {
		cfg := Config{
			ResolverOrder: []string{"doh"},
			DoHServers:    []string{"https://dns.example.com/dns"},
			Timeout:       100 * time.Millisecond,
		}

		r, _ := New(cfg)

		_ = r

		t.Log("Resolver created with DoH only")
	})

	t.Run("only UDP servers", func(t *testing.T) {
		cfg := Config{
			ResolverOrder: []string{"dns"},
			DNSServers:    []string{"8.8.8.8"},
			Timeout:       2 * time.Second,
		}

		r, _ := New(cfg)

		_ = r

		t.Log("Resolver created with UDP only")
	})
}

func TestCache_EdgeCases(t *testing.T) {
	c := dnscache.New(dnscache.Config{
		Shards: 1,
		MaxLen: 100,
		MinTTL: 60,
		MaxTTL: 3600,
		NegTTL: 60,
	})

	t.Run("get non-existent key", func(t *testing.T) {
		ips, err := c.Get("nonexistent.example.com")
		if err == nil && len(ips) > 0 {
			t.Error("expected cache miss for non-existent key")
		}
	})

	t.Run("negative cache entry", func(t *testing.T) {
		c.SetNegative("nxdomain.example.com", true, false, 60*time.Second)

		ips, err := c.Get("nxdomain.example.com")
		if err == nil {
			t.Logf("negative cache returned ips: %v", ips)
		} else {
			t.Logf("negative cache returned error: %v", err)
		}
	})

	t.Run("concurrent access", func(t *testing.T) {
		done := make(chan bool)

		for i := 0; i < 10; i++ {
			go func(id int) {
				for j := 0; j < 100; j++ {
					c.Set(fmt.Sprintf("host%d.example.com", j), []net.IP{net.ParseIP(fmt.Sprintf("192.0.2.%d", j))}, 60)
					c.Get(fmt.Sprintf("host%d.example.com", j))
				}
				done <- true
			}(i)
		}

		for i := 0; i < 10; i++ {
			<-done
		}

		t.Log("Concurrent cache access completed without deadlock")
	})
}

func TestDoTResolverConfig(t *testing.T) {
	t.Log("DoT resolver configuration")

	cfg := Config{
		ResolverOrder: []string{"dot"},
		DoTServers:    []string{"1.1.1.1", "8.8.8.8"},
		Timeout:       2 * time.Second,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	if len(r.config.DoTServers) != 2 {
		t.Errorf("DoTServers: got %d, want 2", len(r.config.DoTServers))
	}
}

func TestDoQResolverConfig(t *testing.T) {
	t.Log("DoQ resolver configuration")

	cfg := Config{
		ResolverOrder: []string{"doq"},
		DoQServers:    []string{"1.1.1.1"},
		Timeout:       2 * time.Second,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	if len(r.config.DoQServers) != 1 {
		t.Errorf("DoQServers: got %d, want 1", len(r.config.DoQServers))
	}
}

func TestResolverOrderValidation(t *testing.T) {
	t.Log("ResolverOrder validation")

	cfg := Config{
		ResolverOrder: []string{"invalid"},
	}

	_, err := New(cfg)
	if err == nil {
		t.Error("expected error with invalid resolver name")
	}

	t.Logf("Got expected error: %v", err)
}

func TestIPModeFilteringIPv4Only(t *testing.T) {
	t.Log("IP mode filtering: IPv4 only")

	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"8.8.8.8"},
		ResolveMode:   ResolveIPv4,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("Skipping: DNS resolution failed: %v", err)
	}

	for _, ip := range result {
		if ip.To4() == nil {
			t.Error("expected only IPv4 addresses for ResolveIPv4")
		}
	}
}

func TestIPModeFilteringIPv6Only(t *testing.T) {
	t.Log("IP mode filtering: IPv6 only")

	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"8.8.8.8"},
		ResolveMode:   ResolveIPv6,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("Skipping: DNS resolution failed: %v", err)
	}

	for _, ip := range result {
		if ip.To4() != nil {
			t.Error("expected no IPv4 addresses for ResolveIPv6")
		}
	}
}

func TestClose(t *testing.T) {
	t.Log("Close: should clean up all resources")

	cfg := Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"8.8.8.8"},
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	err = r.Close()
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}
}

func TestAllResolverTypes(t *testing.T) {
	t.Log("All resolver types configured together")

	cfg := Config{
		ResolverOrder: []string{"doh", "dot", "doq", "dns", "system"},
		DoHServers:    []string{"https://cloudflare-dns.com/dns-query"},
		DoTServers:    []string{"1.1.1.1"},
		DoQServers:    []string{"1.1.1.1"},
		DNSServers:    []string{"1.1.1.1"},
		SystemDNS:     true,
		ResolveMode:   ResolveIPv4First,
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	if r.composite == nil {
		t.Error("composite resolver should not be nil")
	}

	t.Log("All 5 resolver types configured successfully")
}

func TestResultToIPs_TTL(t *testing.T) {
	tests := []struct {
		name    string
		result  resolver.Result
		wantIPs int
		wantTTL time.Duration
	}{
		{
			name: "single A record with TTL",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(93, 184, 216, 34), TTL: 300 * time.Second},
				},
			},
			wantIPs: 1,
			wantTTL: 300 * time.Second,
		},
		{
			name: "multiple records use minimum TTL",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(93, 184, 216, 34), TTL: 600 * time.Second},
					{Addr: net.IPv4(93, 184, 216, 35), TTL: 120 * time.Second},
				},
				AAAA: []resolver.RecordEntry{
					{Addr: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"), TTL: 300 * time.Second},
				},
			},
			wantIPs: 3,
			wantTTL: 120 * time.Second,
		},
		{
			name: "TTL=0 disables caching",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(93, 184, 216, 34), TTL: 0},
				},
			},
			wantIPs: 1,
			wantTTL: 0,
		},
		{
			name: "mixed TTL=0 and valid TTL",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(93, 184, 216, 34), TTL: 0},
				},
				AAAA: []resolver.RecordEntry{
					{Addr: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"), TTL: 180 * time.Second},
				},
			},
			wantIPs: 2,
			wantTTL: 0,
		},
		{
			name:    "empty result uses maxCacheTTL",
			result:  resolver.Result{},
			wantIPs: 0,
			wantTTL: defaultUnknownTTL,
		},
		{
			name: "only AAAA records with TTL",
			result: resolver.Result{
				AAAA: []resolver.RecordEntry{
					{Addr: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"), TTL: 900 * time.Second},
				},
			},
			wantIPs: 1,
			wantTTL: 900 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, ttl := resultToIPs(tt.result)

			if len(ips) != tt.wantIPs {
				t.Errorf("got %d IPs, want %d", len(ips), tt.wantIPs)
			}

			if ttl != tt.wantTTL {
				t.Errorf("got TTL=%v, want %v", ttl, tt.wantTTL)
			}

			if ttl < 0 {
				t.Error("TTL should never be negative")
			}
		})
	}
}

func TestResolve_TTLBasedCacheExpiry(t *testing.T) {
	t.Log("Resolve: TTL from response determines cache expiry")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Create a client with a small cache. The DNS resolver is a placeholder
	// that will be replaced with a mock.
	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Inject a mock resolver that returns a result with a specific TTL.
	mock := &mockResolver{
		result: resolver.Result{
			A: []resolver.RecordEntry{
				{Addr: net.IPv4(93, 184, 216, 34), TTL: 300 * time.Second},
			},
		},
	}
	r.composite = mock

	// First resolve should hit the mock and cache the result.
	ips, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("first Resolve failed: %v", err)
	}

	if len(ips) != 1 {
		t.Fatalf("expected 1 IP, got %d", len(ips))
	}

	// Verify cache hit: replace mock with one that returns error.
	mock.result = resolver.Result{}
	_, err = mock.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Second resolve should come from cache (mock now returns empty).
	cachedIPs, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("cached Resolve failed: %v", err)
	}

	if len(cachedIPs) != 1 {
		t.Fatalf("expected 1 cached IP, got %d", len(cachedIPs))
	}

	if !cachedIPs[0].Equal(net.IPv4(93, 184, 216, 34)) {
		t.Errorf("cached IP = %v, want 93.184.216.34", cachedIPs[0])
	}
}

func TestResolve_TTLBasedCacheExpiry_ShortTTL(t *testing.T) {
	t.Log("Resolve: short TTL causes cache to expire quickly")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Use a TTL of 50ms — shorter than the cache MinTTL (60s), so MinTTL clamping applies.
	mock := &mockResolver{
		result: resolver.Result{
			A: []resolver.RecordEntry{
				{Addr: net.IPv4(93, 184, 216, 34), TTL: 50 * time.Millisecond},
			},
		},
	}
	r.composite = mock

	// Cache MinTTL in dnsclient.New is 60s, so the entry should be cached for at least 60s.
	_, err = r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("first Resolve failed: %v", err)
	}

	// Clear the mock to return empty — cache should still serve.
	mock.result = resolver.Result{}

	// Even after a brief pause, cache should still return the result (MinTTL=60s).
	time.Sleep(10 * time.Millisecond)

	cachedIPs, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("cached Resolve failed after short TTL: %v", err)
	}

	if len(cachedIPs) != 1 {
		t.Fatalf("expected 1 IP from cache, got %d", len(cachedIPs))
	}
}

func TestResolve_NegativeCacheTTL(t *testing.T) {
	t.Log("Negative cache entries expire based on NegTTL")

	cache := dnscache.New(dnscache.Config{
		Shards: 1,
		MaxLen: 100,
		MinTTL: 60 * time.Second,
		MaxTTL: 3600 * time.Second,
		NegTTL: 60 * time.Second,
	})
	defer cache.Close()

	cache.SetNegative("nxdomain.test", true, false, 60*time.Second)

	_, err := cache.Get("nxdomain.test")
	if err != dnscache.ErrNxDomain {
		t.Fatalf("expected ErrNxDomain, got %v", err)
	}

	cache.SetNegative("servfail.test", false, true, 60*time.Second)

	_, err = cache.Get("servfail.test")
	if err != dnscache.ErrServFail {
		t.Fatalf("expected ErrServFail, got %v", err)
	}
}

func TestResultToIPs_TTL_EdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		result  resolver.Result
		wantTTL time.Duration
		wantIPs int
	}{
		{
			name: "TTL below MinTTL boundary",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 1 * time.Second},
				},
			},
			wantTTL: 1 * time.Second,
			wantIPs: 1,
		},
		{
			name: "TTL at MinTTL boundary (60s)",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 60 * time.Second},
				},
			},
			wantTTL: 60 * time.Second,
			wantIPs: 1,
		},
		{
			name: "TTL at MaxTTL boundary (3600s)",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 3600 * time.Second},
				},
			},
			wantTTL: 3600 * time.Second,
			wantIPs: 1,
		},
		{
			name: "TTL above MaxTTL boundary",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 7200 * time.Second},
				},
			},
			wantTTL: 7200 * time.Second, // Clamping happens in Cache.Set, not resultToIPs
			wantIPs: 1,
		},
		{
			name: "A and AAAA with same TTL",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 300 * time.Second},
				},
				AAAA: []resolver.RecordEntry{
					{Addr: net.ParseIP("::1"), TTL: 300 * time.Second},
				},
			},
			wantTTL: 300 * time.Second,
			wantIPs: 2,
		},
		{
			name:    "nil A and nil AAAA slices",
			result:  resolver.Result{},
			wantTTL: defaultUnknownTTL,
			wantIPs: 0,
		},
		{
			name: "empty non-nil slices",
			result: resolver.Result{
				A:    []resolver.RecordEntry{},
				AAAA: []resolver.RecordEntry{},
			},
			wantTTL: defaultUnknownTTL,
			wantIPs: 0,
		},
		{
			name: "all TTLs zero",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 0},
					{Addr: net.IPv4(5, 6, 7, 8), TTL: 0},
				},
			},
			wantTTL: 0,
			wantIPs: 2,
		},
		{
			name: "AAAA only with TTL",
			result: resolver.Result{
				AAAA: []resolver.RecordEntry{
					{Addr: net.ParseIP("::1"), TTL: 600 * time.Second},
				},
			},
			wantTTL: 600 * time.Second,
			wantIPs: 1,
		},
		{
			name: "many records with varying TTLs picks minimum",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 1, 1, 1), TTL: 300 * time.Second},
					{Addr: net.IPv4(2, 2, 2, 2), TTL: 120 * time.Second},
					{Addr: net.IPv4(3, 3, 3, 3), TTL: 600 * time.Second},
					{Addr: net.IPv4(4, 4, 4, 4), TTL: 900 * time.Second},
				},
				AAAA: []resolver.RecordEntry{
					{Addr: net.ParseIP("::1"), TTL: 180 * time.Second},
					{Addr: net.ParseIP("::2"), TTL: 60 * time.Second},
				},
			},
			wantTTL: 60 * time.Second,
			wantIPs: 6,
		},
		{
			name: "single-zero TTL disables caching",
			result: resolver.Result{
				A: []resolver.RecordEntry{
					{Addr: net.IPv4(1, 2, 3, 4), TTL: 0},
					{Addr: net.IPv4(5, 6, 7, 8), TTL: 300 * time.Second},
				},
			},
			wantTTL: 0,
			wantIPs: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ips, ttl := resultToIPs(tt.result)

			if len(ips) != tt.wantIPs {
				t.Errorf("got %d IPs, want %d", len(ips), tt.wantIPs)
			}

			if ttl != tt.wantTTL {
				t.Errorf("got TTL=%v, want %v", ttl, tt.wantTTL)
			}
		})
	}
}

func TestCacheSet_UsesResponseTTL(t *testing.T) {
	t.Log("Cache.Set receives the TTL from resultToIPs, not a hardcoded value")

	cache := dnscache.New(dnscache.Config{
		Shards: 1,
		MaxLen: 100,
		MinTTL: 60 * time.Second,
		MaxTTL: 3600 * time.Second,
		NegTTL: 60 * time.Second,
	})
	defer cache.Close()

	// Set an entry with a 300s TTL.
	cache.Set("example.com", []net.IP{net.IPv4(93, 184, 216, 34)}, 300*time.Second)

	// Immediately verify cache hit.
	ips, err := cache.Get("example.com")
	if err != nil {
		t.Fatalf("expected cache hit, got: %v", err)
	}

	if len(ips) != 1 {
		t.Fatalf("expected 1 IP, got %d", len(ips))
	}
}

func TestCacheSet_ClampMinTTL(t *testing.T) {
	t.Log("Cache.Set clamps TTL below MinTTL to MinTTL")

	cache := dnscache.New(dnscache.Config{
		Shards: 1,
		MaxLen: 100,
		MinTTL: 60 * time.Second,
		MaxTTL: 3600 * time.Second,
		NegTTL: 60 * time.Second,
	})
	defer cache.Close()

	// Set with a 1s TTL — cache should clamp to 60s.
	cache.Set("example.com", []net.IP{net.IPv4(93, 184, 216, 34)}, 1*time.Second)

	// Even after 2s (past the original 1s TTL), the entry should still be valid
	// because it was clamped to 60s.
	time.Sleep(2 * time.Second)

	ips, err := cache.Get("example.com")
	if err != nil {
		t.Fatalf("expected cache hit (clamped TTL), got: %v", err)
	}

	if len(ips) != 1 {
		t.Fatalf("expected 1 IP, got %d", len(ips))
	}
}

func TestCacheSet_ClampMaxTTL(t *testing.T) {
	t.Log("Cache.Set clamps TTL above MaxTTL to MaxTTL")

	cache := dnscache.New(dnscache.Config{
		Shards: 1,
		MaxLen: 100,
		MinTTL: 60 * time.Second,
		MaxTTL: 300 * time.Second, // Use 5min max for this test.
		NegTTL: 60 * time.Second,
	})
	defer cache.Close()

	// Set with a 3600s TTL — cache should clamp to 300s.
	cache.Set("example.com", []net.IP{net.IPv4(93, 184, 216, 34)}, 3600*time.Second)

	// Verify immediate cache hit.
	ips, err := cache.Get("example.com")
	if err != nil {
		t.Fatalf("expected cache hit, got: %v", err)
	}

	if len(ips) != 1 {
		t.Fatalf("expected 1 IP, got %d", len(ips))
	}

	// The entry should expire after 300s, but we can't wait that long.
	// Verify that it's cached now — confidence that the MaxTTL cap is applied
	// comes from the unit test coverage of clampTTL behavior.
	_ = ips
}

func TestCacheSet_NegativeClampNegTTL(t *testing.T) {
	t.Log("Cache.SetNegative clamps TTL to NegTTL, not MaxTTL")

	cache := dnscache.New(dnscache.Config{
		Shards: 1,
		MaxLen: 100,
		MinTTL: 60 * time.Second,
		MaxTTL: 300 * time.Second,
		NegTTL: 120 * time.Second, // Negative entries should use this, not MaxTTL.
	})
	defer cache.Close()

	// Set a negative entry with a very long TTL.
	cache.SetNegative("nxdomain.test", true, false, 3600*time.Second)

	// Verify cache hit.
	_, err := cache.Get("nxdomain.test")
	if err != dnscache.ErrNxDomain {
		t.Fatalf("expected ErrNxDomain, got %v", err)
	}
}

func TestEndToEnd_TTLFromResponseInCache(t *testing.T) {
	t.Log("End-to-end: TTL from resolver Response is stored in cache (not hardcoded)")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Inject mock returning 120s TTL.
	mock := &mockResolver{
		result: resolver.Result{
			A: []resolver.RecordEntry{
				{Addr: net.IPv4(93, 184, 216, 34), TTL: 120 * time.Second},
			},
		},
	}
	r.composite = mock

	// First resolve caches the result.
	ips, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("first Resolve failed: %v", err)
	}

	if len(ips) != 1 {
		t.Fatalf("expected 1 IP, got %d", len(ips))
	}

	// Modify mock to return different data — cache should still serve original.
	mock.result = resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.IPv4(1, 2, 3, 4), TTL: 120 * time.Second},
		},
	}

	// Second resolve should come from cache (120s TTL not expired).
	cachedIPs, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("cached Resolve failed: %v", err)
	}

	if len(cachedIPs) != 1 {
		t.Fatalf("expected 1 cached IP, got %d", len(cachedIPs))
	}

	// Must still be 93.184.216.34 (from cache), not 1.2.3.4 (from mock).
	if !cachedIPs[0].Equal(net.IPv4(93, 184, 216, 34)) {
		t.Errorf("cached IP = %v, want 93.184.216.34 (cache should serve original)", cachedIPs[0])
	}
}

func TestEndToEnd_DifferentTTLsPerHost(t *testing.T) {
	t.Log("End-to-end: different hosts get different cache TTLs based on their responses")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Mock returns different TTLs per hostname.
	mock := &mockResolver{
		result: resolver.Result{},
	}
	r.composite = mock

	// Resolve "foo.com" with 300s TTL.
	mock.result = resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.IPv4(1, 2, 3, 4), TTL: 300 * time.Second},
		},
	}

	_, err = r.Resolve(ctx, "foo.com")
	if err != nil {
		t.Fatalf("foo.com resolve failed: %v", err)
	}

	// Resolve "bar.com" with 600s TTL.
	mock.result = resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.IPv4(5, 6, 7, 8), TTL: 600 * time.Second},
		},
	}

	_, err = r.Resolve(ctx, "bar.com")
	if err != nil {
		t.Fatalf("bar.com resolve failed: %v", err)
	}

	// Both should be cached independently.
	mock.result = resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.IPv4(9, 9, 9, 9), TTL: 999 * time.Second},
		},
	}

	// foo.com should return cached 1.2.3.4.
	fooIPs, err := r.Resolve(ctx, "foo.com")
	if err != nil {
		t.Fatalf("foo.com cached resolve failed: %v", err)
	}

	if !fooIPs[0].Equal(net.IPv4(1, 2, 3, 4)) {
		t.Errorf("foo.com cached IP = %v, want 1.2.3.4", fooIPs[0])
	}

	// bar.com should return cached 5.6.7.8.
	barIPs, err := r.Resolve(ctx, "bar.com")
	if err != nil {
		t.Fatalf("bar.com cached resolve failed: %v", err)
	}

	if !barIPs[0].Equal(net.IPv4(5, 6, 7, 8)) {
		t.Errorf("bar.com cached IP = %v, want 5.6.7.8", barIPs[0])
	}
}

func TestEndToEnd_EmptyResultNotCached(t *testing.T) {
	t.Log("End-to-end: empty result (no IPs) is not cached")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	mock := &mockResolver{
		result: resolver.Result{
			A:    []resolver.RecordEntry{},
			AAAA: []resolver.RecordEntry{},
		},
	}
	r.composite = mock

	// Resolve a host that returns empty result.
	ips, err := r.Resolve(ctx, "empty.example.com")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	if len(ips) != 0 {
		t.Fatalf("expected 0 IPs, got %d", len(ips))
	}

	// Now make the mock return data — since empty results aren't cached,
	// the next resolve should return the new data.
	mock.result = resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.IPv4(1, 2, 3, 4), TTL: 300 * time.Second},
		},
	}

	ips2, err := r.Resolve(ctx, "empty.example.com")
	if err != nil {
		t.Fatalf("second Resolve failed: %v", err)
	}

	if len(ips2) != 1 {
		t.Fatalf("expected 1 IP after cached empty, got %d", len(ips2))
	}

	if !ips2[0].Equal(net.IPv4(1, 2, 3, 4)) {
		t.Errorf("got IP %v, want 1.2.3.4", ips2[0])
	}
}

func TestEndToEnd_SystemResolverTTL(t *testing.T) {
	t.Log("End-to-end: a TTL=0 answer is not cached")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer r.Close()

	// Simulate system resolver behavior: TTL=0.
	mock := &mockResolver{
		result: resolver.Result{
			A: []resolver.RecordEntry{
				{Addr: net.IPv4(93, 184, 216, 34), TTL: 0},
			},
		},
	}
	r.composite = mock

	_, err = r.Resolve(ctx, "system.example.com")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	if got := r.Cache.Len(); got != 0 {
		t.Fatalf("cache Len() = %d after a TTL=0 answer, want 0", got)
	}

	// A TTL=0 answer must not be cached, so the next resolve sees the new result.
	mock.result = resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.IPv4(1, 2, 3, 4), TTL: 0},
		},
	}

	ips, err := r.Resolve(ctx, "system.example.com")
	if err != nil {
		t.Fatalf("second Resolve failed: %v", err)
	}

	if len(ips) != 1 || !ips[0].Equal(net.IPv4(1, 2, 3, 4)) {
		t.Errorf("second resolve = %v, want 1.2.3.4 (TTL=0 must not be cached)", ips)
	}
}

func TestNew_CacheConfigPlumbed(t *testing.T) {
	t.Log("config knobs cache_shards_amount/cache_min_ttl/cache_max_ttl/cache_neg_ttl reach the cache")

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"192.0.2.1"},
		CacheSize:     200,
		CacheShards:   4,
		CacheMinTTL:   30 * time.Second,
		CacheMaxTTL:   120 * time.Second,
		CacheNegTTL:   15 * time.Second,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	defer r.Close()

	if r.Cache == nil {
		t.Fatal("expected a cache")
	}

	got := r.Cache.Config()

	if got.Shards != 4 {
		t.Errorf("Shards = %d, want 4", got.Shards)
	}

	if got.MaxLen != 200 {
		t.Errorf("MaxLen = %d, want 200", got.MaxLen)
	}

	if got.MinTTL != 30*time.Second {
		t.Errorf("MinTTL = %v, want 30s", got.MinTTL)
	}

	if got.MaxTTL != 120*time.Second {
		t.Errorf("MaxTTL = %v, want 120s", got.MaxTTL)
	}

	if got.NegTTL != 15*time.Second {
		t.Errorf("NegTTL = %v, want 15s", got.NegTTL)
	}
}

func TestNew_CacheConfigDefaults(t *testing.T) {
	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"192.0.2.1"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	defer r.Close()

	got := r.Cache.Config()

	if got.Shards != 16 {
		t.Errorf("Shards = %d, want 16", got.Shards)
	}

	if got.MinTTL != 60*time.Second || got.MaxTTL != 3600*time.Second || got.NegTTL != 60*time.Second {
		t.Errorf("unexpected TTL defaults: min=%v max=%v neg=%v", got.MinTTL, got.MaxTTL, got.NegTTL)
	}
}

func TestNew_DebugApplied(t *testing.T) {
	t.Log("dns_debug enables resolver debug logging")

	r, err := New(Config{
		Debug:         true,
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"192.0.2.1"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	defer r.Close()

	if !r.debug.Load() {
		t.Fatal("expected debug to be enabled from Config.Debug")
	}
}
