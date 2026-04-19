package dnsclient

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"sawkins/internal/resolver"
)

// TestResolveAfterClose_ReturnsErrClosed reproduces F-133: Close did not mark the resolver closed, so
// the cache-first path kept answering hits while the composite contract (F-57) says ErrClosed.
func TestResolveAfterClose_ReturnsErrClosed(t *testing.T) {
	r, err := New(Config{
		ResolverOrder: []string{"system"},
		SystemDNS:     true,
		Timeout:       time.Second,
		MaxRetries:    1,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	const (
		host = "cached.example"
		ip   = "192.0.2.10"
	)

	r.Cache.Set(host, []net.IP{net.ParseIP(ip)}, time.Minute)

	ips, err := r.Resolve(context.Background(), host)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP(ip)) {
		t.Fatalf("warm-up Resolve(%q) = %v, %v; want [%s]", host, ips, err, ip)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := r.Resolve(context.Background(), host); !errors.Is(err, resolver.ErrClosed) {
		t.Fatalf("Resolve after Close = %v, want resolver.ErrClosed", err)
	}
}
