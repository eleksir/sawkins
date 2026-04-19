package dohresolver

import (
	"errors"
	"testing"
	"time"

	"sawkins/internal/dnswire"
	"sawkins/internal/resolver"
)

// Campaign 15 F-148 regression: an NXDOMAIN answer over DoH must derive the RFC 2308 negative TTL
// from the authority-section SOA, exactly like the other four transports.
func TestParseDNSResponse_NXDOMAINNegativeTTL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		authority [][]byte
		want      time.Duration
	}{
		{
			name:      "SOA RR TTL 300, MINIMUM 60",
			authority: [][]byte{dohNXDOMAINSOARR(dnswire.TypeSOA, 300, 60)},
			want:      60 * time.Second,
		},
		{
			name: "SOA after an NS record",
			authority: [][]byte{
				dohNXDOMAINNSRR(300),
				dohNXDOMAINSOARR(dnswire.TypeSOA, 600, 120),
			},
			want: 120 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := parseDNSResponse(dohNXDOMAINFixture(tc.authority...))

			var negative *resolver.NegativeTTLError
			if !errors.As(err, &negative) {
				t.Fatalf("parseDNSResponse() error = %v, want NegativeTTLError", err)
			}

			if negative.TTL != tc.want {
				t.Errorf("negative TTL = %v, want %v", negative.TTL, tc.want)
			}
		})
	}
}

func dohNXDOMAINFixture(authority ...[]byte) []byte {
	msg := []byte{
		0x12, 0x34, 0x81, 0x83, // ID, QR|RD|RA, RCODE 3.
		0x00, 0x01, // QDCOUNT.
		0x00, 0x00, // ANCOUNT.
		0x00, byte(len(authority)), // NSCOUNT.
		0x00, 0x00, // ARCOUNT.
		0x00, 0x00, 0x01, 0x00, 0x01, // Question: root, A, IN.
	}

	for _, rr := range authority {
		msg = append(msg, rr...)
	}

	return msg
}

func dohNXDOMAINSOARR(rtype uint16, ttl, minimum uint32) []byte {
	rdata := []byte{
		0x00,                   // MNAME root.
		0x00,                   // RNAME root.
		0x00, 0x00, 0x00, 0x01, // SERIAL.
		0x00, 0x00, 0x00, 0x02, // REFRESH.
		0x00, 0x00, 0x00, 0x03, // RETRY.
		0x00, 0x00, 0x00, 0x04, // EXPIRE.
		byte(minimum >> 24), byte(minimum >> 16), byte(minimum >> 8), byte(minimum),
	}

	return dohNXDOMAINRR(rtype, ttl, rdata)
}

func dohNXDOMAINNSRR(ttl uint32) []byte {
	return dohNXDOMAINRR(dnswire.TypeNS, ttl, []byte{0x00})
}

func dohNXDOMAINRR(rtype uint16, ttl uint32, rdata []byte) []byte {
	rr := []byte{0x00} // NAME: root.
	rr = append(rr,
		byte(rtype>>8), byte(rtype),
		0x00, 0x01, // CLASS IN.
		byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl),
		byte(len(rdata)>>8), byte(len(rdata)),
	)

	return append(rr, rdata...)
}
