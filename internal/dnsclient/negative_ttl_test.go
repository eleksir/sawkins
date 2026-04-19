package dnsclient

import (
	"context"
	"errors"
	"testing"
	"time"

	"sawkins/internal/dnscache"
	"sawkins/internal/resolver"
)

func TestResolve_NegativeTTLFromSOA(t *testing.T) {
	t.Parallel()

	r := newNegativeTestResolver(t)
	r.composite = &mockResolver{
		err: &resolver.NegativeTTLError{Err: resolver.ErrNxDomain, TTL: 120 * time.Second},
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if _, err := r.Resolve(ctx, "missing.example"); !errors.Is(err, resolver.ErrNxDomain) {
		t.Fatalf("Resolve() error = %v, want ErrNxDomain", err)
	}

	if _, err := r.Cache.Get("missing.example"); !errors.Is(err, dnscache.ErrNxDomain) {
		t.Fatalf("cache Get() error = %v, want cached NXDOMAIN", err)
	}
}

func TestResolve_NoSOADoesNotCache(t *testing.T) {
	t.Parallel()

	r := newNegativeTestResolver(t)
	r.composite = &mockResolver{
		err: &resolver.NegativeTTLError{Err: resolver.ErrNxDomain, TTL: 0},
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if _, err := r.Resolve(ctx, "missing.example"); !errors.Is(err, resolver.ErrNxDomain) {
		t.Fatalf("Resolve() error = %v, want ErrNxDomain", err)
	}

	if _, err := r.Cache.Get("missing.example"); !errors.Is(err, dnscache.ErrCacheMiss) {
		t.Fatalf("cache Get() error = %v, want ErrCacheMiss", err)
	}
}

func newNegativeTestResolver(t *testing.T) *Resolver {
	t.Helper()

	r, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		CacheSize:     100,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	t.Cleanup(func() { _ = r.Close() })

	return r
}
