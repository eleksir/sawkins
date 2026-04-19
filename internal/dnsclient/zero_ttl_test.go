package dnsclient

import (
	"net"
	"testing"
	"time"

	"sawkins/internal/resolver"
)

func TestResultToIPs_ZeroTTLDisablesCaching(t *testing.T) {
	t.Parallel()

	result := resolver.Result{
		A: []resolver.RecordEntry{
			{Addr: net.ParseIP("192.0.2.1"), TTL: 0},
		},
	}

	ips, ttl := resultToIPs(result)
	if len(ips) != 1 {
		t.Fatalf("len(ips) = %d, want 1", len(ips))
	}

	if ttl != 0 {
		t.Fatalf("ttl = %v, want 0", ttl)
	}
}

func TestResultToIPs_MinimumPositiveTTL(t *testing.T) {
	t.Parallel()

	result := resolver.Result{
		A:    []resolver.RecordEntry{{Addr: net.ParseIP("192.0.2.1"), TTL: 300 * time.Second}},
		AAAA: []resolver.RecordEntry{{Addr: net.ParseIP("2001:db8::1"), TTL: 120 * time.Second}},
	}

	_, ttl := resultToIPs(result)
	if ttl != 120*time.Second {
		t.Fatalf("ttl = %v, want 120s", ttl)
	}
}
