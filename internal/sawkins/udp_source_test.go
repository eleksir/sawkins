package sawkins

import (
	"net"
	"testing"
)

func TestClientIPAllowed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		addr     *net.UDPAddr
		expected net.IP
		want     bool
	}{
		{
			name:     "same IPv4",
			addr:     &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1234},
			expected: net.ParseIP("192.0.2.10"),
			want:     true,
		},
		{
			name:     "mapped IPv4 is equal",
			addr:     &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.10"), Port: 1234},
			expected: net.ParseIP("192.0.2.10"),
			want:     true,
		},
		{
			name:     "different IPv4",
			addr:     &net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 1234},
			expected: net.ParseIP("192.0.2.10"),
			want:     false,
		},
		{
			name:     "same IPv6",
			addr:     &net.UDPAddr{IP: net.ParseIP("2001:db8::1")},
			expected: net.ParseIP("2001:db8::1"),
			want:     true,
		},
		{
			name:     "different IPv6",
			addr:     &net.UDPAddr{IP: net.ParseIP("2001:db8::2")},
			expected: net.ParseIP("2001:db8::1"),
			want:     false,
		},
		{
			name:     "nil address",
			addr:     nil,
			expected: net.ParseIP("192.0.2.10"),
			want:     false,
		},
		{
			name:     "nil IP",
			addr:     &net.UDPAddr{Port: 1234},
			expected: net.ParseIP("192.0.2.10"),
			want:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := clientIPAllowed(tc.addr, tc.expected); got != tc.want {
				t.Fatalf("clientIPAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}
