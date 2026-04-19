package dnsclient

import (
	"net"
	"testing"
)

var filterSink []net.IP

// filterIPsAddrs returns the four-element mixed corpus used by the filter tests and benchmarks.
func filterIPsAddrs() []net.IP {
	return []net.IP{
		net.ParseIP("192.0.2.1"),
		net.ParseIP("2001:db8::1"),
		net.ParseIP("192.0.2.2"),
		net.ParseIP("2001:db8::2"),
	}
}

// TestFilterIPs_OrderAndMembership pins the observable contract of every resolve mode: exact
// ordering, membership, and header independence from the input slice.
func TestFilterIPs_OrderAndMembership(t *testing.T) {
	t.Parallel()

	mixed := filterIPsAddrs()
	v4Only := []net.IP{mixed[0], mixed[2]}
	v6Only := []net.IP{mixed[1], mixed[3]}

	tests := []struct {
		name  string
		mode  ResolveMode
		input []net.IP
		want  []string
	}{
		{name: "mixed/ipv4_first", mode: ResolveIPv4First, input: mixed, want: []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}},
		{name: "mixed/ipv6_first", mode: ResolveIPv6First, input: mixed, want: []string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"}},
		{name: "mixed/ipv4_only", mode: ResolveIPv4, input: mixed, want: []string{"192.0.2.1", "192.0.2.2"}},
		{name: "mixed/ipv6_only", mode: ResolveIPv6, input: mixed, want: []string{"2001:db8::1", "2001:db8::2"}},
		{name: "v4only/ipv4_first", mode: ResolveIPv4First, input: v4Only, want: []string{"192.0.2.1", "192.0.2.2"}},
		{name: "v4only/ipv6_first", mode: ResolveIPv6First, input: v4Only, want: []string{"192.0.2.1", "192.0.2.2"}},
		{name: "v4only/ipv6_only", mode: ResolveIPv6, input: v4Only, want: nil},
		{name: "v6only/ipv6_first", mode: ResolveIPv6First, input: v6Only, want: []string{"2001:db8::1", "2001:db8::2"}},
		{name: "v6only/ipv4_first", mode: ResolveIPv4First, input: v6Only, want: []string{"2001:db8::1", "2001:db8::2"}},
		{name: "v6only/ipv4_only", mode: ResolveIPv4, input: v6Only, want: nil},
		{name: "empty/ipv4_first", mode: ResolveIPv4First, input: nil, want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := &Resolver{config: Config{ResolveMode: tc.mode}}

			snapshot := append([]net.IP(nil), tc.input...)
			got := r.filterIPs(tc.input)

			if len(got) != len(tc.want) {
				t.Fatalf("filterIPs() = %v, want %v", got, tc.want)
			}

			for i, want := range tc.want {
				if got[i].String() != want {
					t.Fatalf("filterIPs()[%d] = %v, want %s (full=%v)", i, got[i], want, got)
				}
			}

			if len(got) > 0 {
				got[0] = net.ParseIP("203.0.113.9")

				for i := range snapshot {
					if tc.input[i].String() != snapshot[i].String() {
						t.Fatalf("filterIPs mutated the caller's slice at %d: %v, want %v", i, tc.input[i], snapshot[i])
					}
				}
			}
		})
	}
}

// TestFilterIPs_SingleAllocation guards the allocation budget of the cache-hit path: one result slice,
// never the intermediate per-family partitions.
func TestFilterIPs_SingleAllocation(t *testing.T) {
	addrs := filterIPsAddrs()

	modes := []ResolveMode{ResolveIPv4First, ResolveIPv6First, ResolveIPv4, ResolveIPv6}

	for _, mode := range modes {
		r := &Resolver{config: Config{ResolveMode: mode}}

		allocs := testing.AllocsPerRun(200, func() {
			filterSink = r.filterIPs(addrs)
		})

		if allocs > 1 {
			t.Fatalf("mode %d: filterIPs allocates %.0f objects per call, want at most 1", mode, allocs)
		}
	}
}
