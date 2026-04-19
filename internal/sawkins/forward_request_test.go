package sawkins

import (
	"net"
	"testing"
)

// TestBuildForwardRequest_Guards covers F-68: the helper's documented guard must hold for arbitrary
// bytes and offsets, including a domain ATYP with no length octet and a negative offset.
func TestBuildForwardRequest_Guards(t *testing.T) {
	t.Parallel()

	client := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}

	cases := map[string]struct {
		pkt        []byte
		dataOffset int
	}{
		"domain atyp with no length octet": {pkt: []byte{0x00, 0x00, 0x00, 0x03}, dataOffset: 4},
		"negative offset":                  {pkt: []byte{0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80}, dataOffset: -1},
		"offset past end":                  {pkt: []byte{0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80}, dataOffset: 11},
		"truncated domain name":            {pkt: []byte{0x00, 0x00, 0x00, 0x03, 0x05, 'a'}, dataOffset: 7},
		"unsupported atyp":                 {pkt: []byte{0x00, 0x00, 0x00, 0xFF}, dataOffset: 4},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if req := buildForwardRequest(tc.pkt, tc.dataOffset, client); req != nil {
				t.Fatalf("buildForwardRequest() = %+v, want nil", req)
			}
		})
	}
}

// TestBuildForwardRequest_ValidDomain keeps the guard from rejecting a well-formed domain packet.
func TestBuildForwardRequest_ValidDomain(t *testing.T) {
	t.Parallel()

	pkt := []byte{0x00, 0x00, 0x00, AddrTypeDomain, 0x03, 'a', 'b', 'c', 0x00, 0x50, 'p', 'a', 'y'}
	client := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}

	req := buildForwardRequest(pkt, 10, client)
	if req == nil {
		t.Fatal("buildForwardRequest() = nil, want a request")
	}

	if req.dstHost != "abc" || req.dstPort != 80 {
		t.Fatalf("buildForwardRequest() = host %q port %d, want abc:80", req.dstHost, req.dstPort)
	}

	if string(req.payload) != "pay" {
		t.Fatalf("payload = %q, want %q", req.payload, "pay")
	}
}
