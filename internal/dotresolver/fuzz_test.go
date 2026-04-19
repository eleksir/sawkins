package dotresolver

import (
	"net"
	"strings"
	"testing"
)

// FuzzParseDNSResponse asserts that the DoT response classifier never panics, rejects a truncated
// response (RFC 7766 Section 5), and never reports a negative TTL.
func FuzzParseDNSResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0x00, 0x00, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x01, 0x00, 0x01})
	f.Add([]byte{0x00, 0x00, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x01, 0x00, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		result, err := parseDNSResponse(data)

		if len(data) >= 3 && data[2]&0x02 != 0 && err == nil {
			t.Fatal("parseDNSResponse accepted a truncated (TC=1) response")
		}

		if err != nil {
			return
		}

		for _, entry := range result.A {
			if entry.TTL < 0 {
				t.Fatalf("A entry carries negative TTL %s", entry.TTL)
			}
		}

		for _, entry := range result.AAAA {
			if entry.TTL < 0 {
				t.Fatalf("AAAA entry carries negative TTL %s", entry.TTL)
			}
		}
	})
}

// FuzzExtractHost asserts that the TLS ServerName default is the bare host of a formatted server
// address, including a bracketed IPv6 literal (RFC 8310 Section 3.1).
func FuzzExtractHost(f *testing.F) {
	f.Add("dns.example")
	f.Add("dns.example:853")
	f.Add("1.1.1.1")
	f.Add("[2001:db8::1]:853")

	f.Fuzz(func(t *testing.T, server string) {
		addr := formatServerAddress(server)

		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return
		}

		if got := extractHost(addr); got != host {
			t.Fatalf("extractHost(%q) = %q, want %q", addr, got, host)
		}
	})
}

// FuzzFormatServerAddress asserts that a formatted DoT server address splits into a host and a
// port and is idempotent for every documented server form (RFC 7858 Section 3.1).
func FuzzFormatServerAddress(f *testing.F) {
	f.Add("1.1.1.1")
	f.Add("1.1.1.1:853")
	f.Add("::1")
	f.Add("[::1]:853")
	f.Add("")
	f.Add("dns.example")

	f.Fuzz(func(t *testing.T, server string) {
		// Arbitrary config text is out of contract: the dial reports the error.
		if !plausibleServer(server) {
			return
		}

		addr := formatServerAddress(server)

		if _, _, err := net.SplitHostPort(addr); err != nil {
			t.Fatalf("formatServerAddress(%q) = %q, which does not split: %v", server, addr, err)
		}

		if again := formatServerAddress(addr); again != addr {
			t.Fatalf("formatServerAddress is not idempotent for %q: %q then %q", server, addr, again)
		}
	})
}

// plausibleServer reports whether server is a configuration value the resolver can dial: empty,
// host:port, a bare IP literal, a bracketed IP literal, or a DNS name.
func plausibleServer(server string) bool {
	if server == "" {
		return true
	}

	if _, _, err := net.SplitHostPort(server); err == nil {
		return true
	}

	host := strings.TrimSuffix(strings.TrimPrefix(server, "["), "]")
	if net.ParseIP(host) != nil {
		return true
	}

	return isHostname(host)
}

// isHostname applies the RFC 1123 hostname rule: dot-separated labels of letters, digits, and
// hyphens, each at most 63 octets.
func isHostname(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}

	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 {
			return false
		}

		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}

	return true
}
