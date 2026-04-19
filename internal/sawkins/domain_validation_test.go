package sawkins

import (
	"strings"
	"testing"
)

// TestParseRequestAddress_RejectsInvalidDomain covers F-62 at the SOCKS boundary: a domain target
// whose labels or total wire length violate RFC 1035 must be rejected, not resolved.
func TestParseRequestAddress_RejectsInvalidDomain(t *testing.T) {
	t.Parallel()

	label63 := strings.Repeat("a", 63)

	cases := map[string]string{
		"label over 63 octets": strings.Repeat("a", 64) + ".example",
		"name over 255 octets": strings.Join([]string{label63, label63, label63, label63}, "."),
		"empty inner label":    "a..b",
	}

	for name, domain := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			buf := make([]byte, 5+len(domain)+2)
			buf[0] = ProtocolVersion
			buf[1] = CmdConnect
			buf[3] = AddrTypeDomain
			buf[4] = byte(len(domain))
			copy(buf[5:], domain)

			if _, err := parseRequestAddress(AddrTypeDomain, buf); err == nil {
				t.Fatalf("parseRequestAddress(%d-byte domain) = nil error, want a rejection", len(domain))
			}
		})
	}
}
