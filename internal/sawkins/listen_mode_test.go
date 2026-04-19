package sawkins

import (
	"testing"

	"sawkins/internal/dnsclient"
)

// TestListenAddressForMode covers F-85: only a wildcard address may be translated between families.
func TestListenAddressForMode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		listen string
		mode   dnsclient.ServerMode
		want   string
	}{
		{name: "ipv4 wildcard stays", listen: "0.0.0.0", mode: dnsclient.ServerIPv4, want: "0.0.0.0"},
		{name: "ipv4 gets an ipv6 wildcard", listen: "::", mode: dnsclient.ServerIPv4, want: "0.0.0.0"},
		{name: "ipv6 gets a wildcard from ipv4 zero", listen: "0.0.0.0", mode: dnsclient.ServerIPv6, want: "::"},
		{name: "ipv6 wildcard stays", listen: "::", mode: dnsclient.ServerIPv6, want: "::"},
		{name: "ipv6 keeps an ipv4 literal", listen: "127.0.0.1", mode: dnsclient.ServerIPv6, want: "127.0.0.1"},
		{name: "ipv4 keeps an ipv6 literal", listen: "::1", mode: dnsclient.ServerIPv4, want: "::1"},
		{name: "ipv4 keeps a hostname", listen: "localhost", mode: dnsclient.ServerIPv4, want: "localhost"},
		{name: "ipv6 keeps a hostname", listen: "localhost", mode: dnsclient.ServerIPv6, want: "localhost"},
		{name: "bracketed ipv6 wildcard is translated", listen: "[::]", mode: dnsclient.ServerIPv4, want: "0.0.0.0"},
		{name: "mixed leaves the address alone", listen: "0.0.0.0", mode: dnsclient.ServerMixed, want: "0.0.0.0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := listenAddressForMode(tc.listen, tc.mode); got != tc.want {
				t.Fatalf("listenAddressForMode(%q, %v) = %q, want %q", tc.listen, tc.mode, got, tc.want)
			}
		})
	}
}
