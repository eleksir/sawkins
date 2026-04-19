package sawkins

import (
	"net"
	"testing"
)

// FuzzBuildForwardRequest asserts that the UDP forward-request builder never panics on arbitrary
// packet bytes. The helper parses an attacker-controlled SOCKS5 UDP header, so an out-of-bounds
// slice would be a remote denial of service. RFC 1928 Section 7 defines the header layout.
func FuzzBuildForwardRequest(f *testing.F) {
	// IPv4: RSV(2) FRAG(1) ATYP(1) ADDR(4) PORT(2)
	f.Add([]byte{0x00, 0x00, 0x00, AddrTypeIPv4, 127, 0, 0, 1, 0x00, 0x50}, 10, "127.0.0.1:1234")
	// Domain: RSV(2) FRAG(1) ATYP(1) LEN(1) NAME(n) PORT(2)
	f.Add([]byte{0x00, 0x00, 0x00, AddrTypeDomain, 0x03, 'a', 'b', 'c', 0x00, 0x50}, 10, "127.0.0.1:1234")
	// IPv6: RSV(2) FRAG(1) ATYP(1) ADDR(16) PORT(2)
	f.Add([]byte{0x00, 0x00, 0x00, AddrTypeIPv6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x50}, 22, "127.0.0.1:1234")
	// Domain ATYP at the end of the buffer: the length octet is missing.
	f.Add([]byte{0x00, 0x00, 0x00, AddrTypeDomain}, 4, "127.0.0.1:1234")
	// Negative payload offset.
	f.Add([]byte{0x00, 0x00, 0x00, AddrTypeIPv4, 127, 0, 0, 1, 0x00, 0x50}, -1, "127.0.0.1:1234")

	f.Fuzz(func(t *testing.T, pktData []byte, dataOffset int, clientAddr string) {
		addr, err := net.ResolveUDPAddr("udp", clientAddr)
		if err != nil {
			addr = nil
		}

		_ = buildForwardRequest(pktData, dataOffset, addr)
	})
}

// FuzzNewACL asserts that ACL construction never panics on arbitrary CIDR strings. The allow and
// deny lists come from configuration, but a malformed entry must yield an error, not a crash.
func FuzzNewACL(f *testing.F) {
	f.Add("10.0.0.0/8", "192.168.0.0/16", true)
	f.Add("", "", false)
	f.Add("::1/128", "not-a-cidr", true)
	f.Add("10.0.0.0/8", "10.0.0.0/8", false)

	f.Fuzz(func(t *testing.T, allow, deny string, defaultAllow bool) {
		acl, err := NewACL([]string{allow}, []string{deny}, defaultAllow)
		if err != nil {
			return
		}

		_ = acl.Allow("10.0.0.1")
	})
}

// FuzzACLAllow asserts that the ACL decision never panics on arbitrary address strings. The address
// arrives from a client connection, so an unparseable value must fall back to the default policy.
func FuzzACLAllow(f *testing.F) {
	f.Add("127.0.0.1")
	f.Add("")
	f.Add("::1")
	f.Add("not-an-ip")

	f.Fuzz(func(t *testing.T, ip string) {
		acl, err := NewACL([]string{"10.0.0.0/8"}, nil, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		_ = acl.Allow(ip)
	})
}

// FuzzParseRequestAddress asserts that the SOCKS5 address parser never panics on arbitrary request
// buffers. The header and address come straight from the client, so an out-of-bounds slice would
// be a remote denial of service. RFC 1928 Section 4 defines the ATYP-specific layout.
func FuzzParseRequestAddress(f *testing.F) {
	// IPv4: header + ADDR(4) + PORT(2)
	f.Add(AddrTypeIPv4, []byte{0x05, 0x01, 0x00, AddrTypeIPv4, 127, 0, 0, 1, 0x00, 0x50})
	// Domain: header + LEN(1) + NAME(n) + PORT(2)
	f.Add(AddrTypeDomain, []byte{0x05, 0x01, 0x00, AddrTypeDomain, 0x03, 'a', 'b', 'c', 0x00, 0x50})
	// IPv6: header + ADDR(16) + PORT(2)
	f.Add(AddrTypeIPv6, []byte{0x05, 0x01, 0x00, AddrTypeIPv6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x50})
	// Unsupported ATYP.
	f.Add(byte(0xFF), []byte{0x05, 0x01, 0x00, 0xFF})

	f.Fuzz(func(t *testing.T, atyp byte, buf []byte) {
		_, _ = parseRequestAddress(atyp, buf)
	})
}
