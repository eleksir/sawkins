package sawkins

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"sawkins/internal/dnsclient"
	"sawkins/internal/dnswire"
)

// FuzzValidDomainName asserts that a name accepted by the SOCKS5 address validator is also
// encodable by the DNS name builder. RFC 1035 Sections 2.3.1 and 3.1 define both sets of limits.
func FuzzValidDomainName(f *testing.F) {
	f.Add("example.com")
	f.Add("")
	f.Add("a..b")
	f.Add(".")
	f.Add("a.b.c")

	f.Fuzz(func(t *testing.T, name string) {
		if !validDomainName(name) {
			return
		}

		if dnswire.BuildName(name) == nil {
			t.Fatalf("validDomainName accepted %q but BuildName rejected it", name)
		}
	})
}

// FuzzListenAddress asserts that the composed listen address always splits back into a host and a
// port. A bare IPv6 literal must not produce a "too many colons" address (F-63).
func FuzzListenAddress(f *testing.F) {
	f.Add("0.0.0.0", 1080)
	f.Add("::", 1080)
	f.Add("::1", 1080)
	f.Add("[::]", 1080)
	f.Add("127.0.0.1", 0)

	f.Fuzz(func(t *testing.T, host string, port int) {
		// Arbitrary config text is out of contract: net.Listen reports the error at startup.
		if !plausibleListenHost(host) {
			return
		}

		addr := listenAddress(host, port)

		_, gotPort, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("listenAddress(%q, %d) = %q, which does not split: %v", host, port, addr, err)
		}

		if gotPort != strconv.Itoa(port) {
			t.Fatalf("listenAddress(%q, %d) = %q, port %q", host, port, addr, gotPort)
		}
	})
}

// plausibleListenHost reports whether host is a configuration value the listener can accept: an
// empty host, an IP literal, a bracketed IP literal, or a hostname.
func plausibleListenHost(host string) bool {
	if host == "" {
		return true
	}

	if net.ParseIP(host) != nil {
		return true
	}

	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return net.ParseIP(host[1:len(host)-1]) != nil
	}

	return isHostname(host)
}

// isHostname applies the RFC 1123 hostname rule: dot-separated labels of letters, digits, and
// hyphens, each at most 63 octets. DNS permits wider label bytes, but a listener host does not.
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

// FuzzModeStringParsers asserts that the string-to-mode converters always return a value from the
// documented enum, even for an unknown string.
func FuzzModeStringParsers(f *testing.F) {
	f.Add("ipv4")
	f.Add("ipv6")
	f.Add("mixed")
	f.Add("ipv4-first")
	f.Add("nonsense")

	f.Fuzz(func(t *testing.T, value string) {
		if mode := ResolveModeFromString(value); mode < dnsclient.ResolveIPv4First || mode > dnsclient.ResolveIPv6 {
			t.Fatalf("ResolveModeFromString(%q) returned %d", value, mode)
		}

		if mode := DNSModeFromString(value); mode < dnsclient.DNSMixed || mode > dnsclient.DNSIPv6 {
			t.Fatalf("DNSModeFromString(%q) returned %d", value, mode)
		}

		if mode := ServerModeFromString(value); mode < dnsclient.ServerIPv4First || mode > dnsclient.ServerIPv6 {
			t.Fatalf("ServerModeFromString(%q) returned %d", value, mode)
		}
	})
}
