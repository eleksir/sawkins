package doqresolver

import "testing"

// TestExtractHost_IPv6 is the regression test for the bracketed-IPv6 ServerName bug found by
// FuzzExtractHost (RFC 8310 Section 3.1).
func TestExtractHost_IPv6(t *testing.T) {
	tests := []struct {
		server string
		want   string
	}{
		{"dns.example", "dns.example"},
		{"dns.example:853", "dns.example"},
		{"1.1.1.1:853", "1.1.1.1"},
		{"[2001:db8::1]:853", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
	}

	for _, tc := range tests {
		t.Run(tc.server, func(t *testing.T) {
			if got := extractHost(tc.server); got != tc.want {
				t.Fatalf("extractHost(%q) = %q, want %q", tc.server, got, tc.want)
			}
		})
	}
}
