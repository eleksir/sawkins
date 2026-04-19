package dnswire

import "testing"

func TestParseTTL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  uint32
		want uint32
	}{
		{name: "zero", raw: 0, want: 0},
		{name: "normal", raw: 300, want: 300},
		{name: "max signed", raw: 0x7FFFFFFF, want: 0x7FFFFFFF},
		{name: "msb set", raw: 0x80000000, want: 0},
		{name: "all bits", raw: 0xFFFFFFFF, want: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := parseTTL(tc.raw); got != tc.want {
				t.Fatalf("parseTTL(0x%08X) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseDNSResponseFull_TTLMSBIsZero(t *testing.T) {
	t.Parallel()

	// Header: QR|RD|RA, NOERROR; QD=0, AN=1; one A RR with TTL 0x80000000.
	data := []byte{
		0x00, 0x00, // ID.
		0x81, 0x80, // Flags.
		0x00, 0x00, // QDCOUNT.
		0x00, 0x01, // ANCOUNT.
		0x00, 0x00, // NSCOUNT.
		0x00, 0x00, // ARCOUNT.
		0x00,       // NAME: root.
		0x00, 0x01, // TYPE: A.
		0x00, 0x01, // CLASS: IN.
		0x80, 0x00, 0x00, 0x00, // TTL: MSB set.
		0x00, 0x04, // RDLENGTH.
		192, 0, 2, 1, // RDATA.
	}

	result, err := ParseDNSResponseFull(data)
	if err != nil {
		t.Fatalf("ParseDNSResponseFull() error = %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("len(result.A) = %d, want 1", len(result.A))
	}

	if result.A[0].TTL != 0 {
		t.Fatalf("TTL = %d, want 0", result.A[0].TTL)
	}
}
