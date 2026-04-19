package sawkins

import (
	"net"
	"testing"
)

// TestListenAddress covers F-63: a bare IPv6 listen host must be bracketed and must never be
// concatenated as ":::port".
func TestListenAddress(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		host string
		want string
	}{
		"ipv4 wildcard":       {host: "0.0.0.0", want: "0.0.0.0:1080"},
		"ipv4 loopback":       {host: "127.0.0.1", want: "127.0.0.1:1080"},
		"hostname":            {host: "localhost", want: "localhost:1080"},
		"ipv6 wildcard":       {host: "::", want: "[::]:1080"},
		"ipv6 loopback":       {host: "::1", want: "[::1]:1080"},
		"ipv6 bracketed":      {host: "[::]", want: "[::]:1080"},
		"ipv6 address":        {host: "2001:db8::1", want: "[2001:db8::1]:1080"},
		"ipv6 addr bracketed": {host: "[2001:db8::1]", want: "[2001:db8::1]:1080"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := listenAddress(tc.host, 1080)
			if got != tc.want {
				t.Fatalf("listenAddress(%q, 1080) = %q, want %q", tc.host, got, tc.want)
			}

			if _, _, err := net.SplitHostPort(got); err != nil {
				t.Fatalf("listenAddress(%q, 1080) = %q is not host:port: %v", tc.host, got, err)
			}
		})
	}
}
