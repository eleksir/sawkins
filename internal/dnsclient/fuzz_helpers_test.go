package dnsclient

import (
	"net"
	"testing"
	"time"

	"sawkins/internal/resolver"
)

// FuzzFilterServersByFamily asserts that family filtering never drops every configured server: the
// documented fallback keeps the original non-empty list.
func FuzzFilterServersByFamily(f *testing.F) {
	for _, server := range []string{"1.1.1.1", "1.1.1.1:53", "[2606:4700:4700::1111]:53", "dns.example", "", "::1"} {
		f.Add(server, int(DNSMixed))
		f.Add(server, int(DNSIPv4))
		f.Add(server, int(DNSIPv6))
	}

	f.Fuzz(func(t *testing.T, server string, mode int) {
		switch mode % 3 {
		case 0:
			mode = int(DNSMixed)
		case 1:
			mode = int(DNSIPv4)
		default:
			mode = int(DNSIPv6)
		}

		original := []string{server}

		got := filterServersByFamily(original, DNSMode(mode))
		if len(got) == 0 {
			t.Fatalf("filterServersByFamily(%q, mode %d) returned an empty list", server, mode)
		}

		for _, entry := range got {
			if entry != server {
				t.Fatalf("filterServersByFamily fabricated %q from %q", entry, server)
			}
		}
	})
}

// FuzzResultToIPs asserts the TTL domain: a result with any zero/negative TTL disables caching
// (returns 0), and the returned TTL is never negative (RFC 1035 Section 4.1.3).
func FuzzResultToIPs(f *testing.F) {
	f.Add(uint8(1), int64(60))
	f.Add(uint8(3), int64(0))
	f.Add(uint8(0), int64(-1))

	f.Fuzz(func(t *testing.T, count uint8, ttlSeconds int64) {
		if ttlSeconds < 0 {
			ttlSeconds = 0
		}

		if ttlSeconds > 86_400 {
			ttlSeconds = 86_400
		}

		ttl := time.Duration(ttlSeconds) * time.Second

		var result resolver.Result

		for i := range int(count % 8) {
			addr := net.IPv4(127, 0, byte(i), 1)
			if i%2 == 0 {
				result.A = append(result.A, resolver.RecordEntry{Addr: addr, TTL: ttl})
			} else {
				result.AAAA = append(result.AAAA, resolver.RecordEntry{Addr: addr, TTL: ttl})
			}
		}

		ips, got := resultToIPs(result)

		if got < 0 {
			t.Fatalf("resultToIPs returned negative TTL %s", got)
		}

		if len(ips) != len(result.A)+len(result.AAAA) {
			t.Fatalf("returned %d IPs for %d entries", len(ips), len(result.A)+len(result.AAAA))
		}

		if len(result.A)+len(result.AAAA) > 0 && ttl <= 0 && got != 0 {
			t.Fatalf("zero TTL produced cacheable TTL %s", got)
		}
	})
}
