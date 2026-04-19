package dohresolver

import (
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// FuzzParseDNSResponse asserts that the DoH response classifier never panics, rejects a truncated
// response, and never reports a negative TTL.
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

// FuzzValidateServerURL asserts that URL validation never panics and that an accepted server is an
// https URL with a host (RFC 8484 Section 5).
func FuzzValidateServerURL(f *testing.F) {
	f.Add("https://dns.example/dns-query")
	f.Add("HTTPS://DNS.EXAMPLE/dns-query")
	f.Add("http://dns.example/dns-query")
	f.Add("")
	f.Add("https://")
	f.Add("not a url")

	f.Fuzz(func(t *testing.T, server string) {
		if err := validateServerURL(server); err != nil {
			return
		}

		parsed, err := url.Parse(server)
		if err != nil {
			t.Fatalf("validateServerURL accepted an unparseable URL %q", server)
		}

		if !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
			t.Fatalf("validateServerURL accepted %q (scheme %q, host %q)", server, parsed.Scheme, parsed.Host)
		}
	})
}

// FuzzResponseAge asserts that a parsed HTTP Age header is never negative. A negative duration
// would make subtractAge treat a stale answer as fresh (RFC 8484 Section 5, RFC 9111 Section 5.1).
func FuzzResponseAge(f *testing.F) {
	f.Add("")
	f.Add("120")
	f.Add("0")
	f.Add("-1")
	f.Add("not-a-number")
	f.Add("9223372036854775807")

	f.Fuzz(func(t *testing.T, value string) {
		if age := responseAge(value); age < 0 {
			t.Fatalf("responseAge(%q) returned negative duration %s", value, age)
		}
	})
}

// FuzzSubtractAge asserts that age subtraction never produces a negative TTL and never increases a
// TTL.
func FuzzSubtractAge(f *testing.F) {
	f.Add(uint32(120), "60")
	f.Add(uint32(0), "120")
	f.Add(uint32(0), "9223372036854775807")

	f.Fuzz(func(t *testing.T, ttlSeconds uint32, value string) {
		result := Result{A: []RecordEntry{{
			Addr: net.IPv4(127, 0, 0, 1),
			TTL:  time.Duration(ttlSeconds) * time.Second,
		}}}

		got := subtractAge(result, responseAge(value))
		if got.A[0].TTL < 0 {
			t.Fatalf("subtractAge returned negative TTL %s", got.A[0].TTL)
		}

		if got.A[0].TTL > result.A[0].TTL {
			t.Fatalf("subtractAge increased TTL from %s to %s", result.A[0].TTL, got.A[0].TTL)
		}
	})
}
