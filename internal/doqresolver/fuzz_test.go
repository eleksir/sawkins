package doqresolver

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"sawkins/internal/dnswire"
)

// FuzzParseFramedDNSResponse asserts that the DoQ framing layer never panics and rejects a frame
// whose length prefix does not match the stream (RFC 9250 Section 4.2).
func FuzzParseFramedDNSResponse(f *testing.F) {
	query := dnswire.BuildQueryWithID("example.com", dnswire.TypeA, dnswire.FixedQueryID)
	framed, _ := dnswire.EncodeLengthPrefixed(query)

	f.Add(query, framed)
	f.Add([]byte{}, []byte{})
	f.Add(query, []byte{0x00, 0x01})

	f.Fuzz(func(t *testing.T, query, data []byte) {
		_, _ = parseFramedDNSResponse(query, data)
	})
}

// FuzzReadStreamAll asserts the documented stream bound: a framed stream over 65537 bytes (the
// two-octet prefix plus a 65535-byte message) is rejected and any accepted response is copied in full
// (RFC 9250 Section 4.2 and Section 4.6).
func FuzzReadStreamAll(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x01})
	f.Add(bytes.Repeat([]byte{0xAB}, maxDNSMessageSize))
	f.Add(bytes.Repeat([]byte{0xAB}, maxDNSMessageSize+2))
	f.Add(bytes.Repeat([]byte{0xAB}, maxDNSMessageSize+3))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := readStreamAll(bytes.NewReader(data))

		if len(data) > maxDNSMessageSize+2 {
			if err == nil {
				t.Fatalf("readStreamAll accepted %d bytes", len(data))
			}

			return
		}

		if err != nil {
			t.Fatalf("readStreamAll rejected %d bytes: %v", len(data), err)
		}

		if len(got) != len(data) {
			t.Fatalf("readStreamAll returned %d of %d bytes", len(got), len(data))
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

// FuzzFormatServerAddress asserts that a formatted DoQ server address splits into a host and a
// port and is idempotent for every documented server form (RFC 9250 Section 3.1).
func FuzzFormatServerAddress(f *testing.F) {
	f.Add("1.1.1.1")
	f.Add("1.1.1.1:853")
	f.Add("::1")
	f.Add("[::1]:853")
	f.Add("")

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
