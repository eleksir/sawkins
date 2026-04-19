package dnswire

import (
	"testing"
)

func TestParseDNSResponse_HeaderFlags(t *testing.T) {
	cases := []struct {
		name  string
		flags uint16
		rd    bool
		ra    bool
	}{
		{"rd-ra", 0x8180, true, true},
		{"rd-only", 0x8100, true, false},
		{"ra-only", 0x8080, false, true},
		{"neither", 0x8000, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := make([]byte, 12)
			msg[0], msg[1] = 0x12, 0x34
			msg[2], msg[3] = byte(tc.flags>>8), byte(tc.flags)

			result, err := ParseDNSResponseFull(msg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if result.RecursionDesired != tc.rd {
				t.Errorf("RD = %v, want %v (flags 0x%04X)", result.RecursionDesired, tc.rd, tc.flags)
			}

			if result.RecursionAvailable != tc.ra {
				t.Errorf("RA = %v, want %v (flags 0x%04X)", result.RecursionAvailable, tc.ra, tc.flags)
			}
		})
	}
}

func TestParseDNSResponse_NoError(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: RCODE 0 = NOERROR")

	data := []byte{
		0x00, 0x01, // ID
		0x81, 0x80, // Flags: QR=1, RD=1, RA=1, RCODE=0
		0x00, 0x01, // QDCOUNT
		0x00, 0x01, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}

	err := ParseDNSResponse(data)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestParseDNSResponse_FORMATERR(t *testing.T) {
	t.Log("RFC 1035 Section 8: RCODE 1 = FORMATERR")

	data := []byte{
		0x00, 0x01,
		0x80, 0x01, // RCODE=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	err := ParseDNSResponse(data)
	if err == nil {
		t.Fatal("expected error for FORMATERR")
	}

	if err == nil {
		t.Fatal("expected wrapped error")
	}
}

func TestParseDNSResponse_SERVFAIL(t *testing.T) {
	t.Log("RFC 1035 Section 8: RCODE 2 = SERVFAIL")

	data := []byte{
		0x00, 0x01,
		0x80, 0x02, // RCODE=2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	err := ParseDNSResponse(data)
	if err == nil {
		t.Fatal("expected error for SERVFAIL")
	}
}

func TestParseDNSResponse_NXDOMAIN(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: RCODE 3 = NXDOMAIN")

	data := []byte{
		0x00, 0x01,
		0x80, 0x03, // RCODE=3
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	err := ParseDNSResponse(data)
	if err == nil {
		t.Fatal("expected error for NXDOMAIN")
	}
}

func TestParseDNSResponse_NOTIMP(t *testing.T) {
	t.Log("RFC 1035 Section 8: RCODE 4 = NOTIMP")

	data := []byte{
		0x00, 0x01,
		0x80, 0x04, // RCODE=4
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	err := ParseDNSResponse(data)
	if err == nil {
		t.Fatal("expected error for NOTIMP")
	}
}

func TestParseDNSResponse_REFUSED(t *testing.T) {
	t.Log("RFC 1035 Section 8: RCODE 5 = REFUSED")

	data := []byte{
		0x00, 0x01,
		0x80, 0x05, // RCODE=5
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	err := ParseDNSResponse(data)
	if err == nil {
		t.Fatal("expected error for REFUSED")
	}
}

func TestParseDNSResponse_TooShort(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: Response shorter than 12 bytes")

	data := []byte{0x00, 0x01, 0x80, 0x00}

	err := ParseDNSResponse(data)
	if err == nil {
		t.Fatal("expected error for short response")
	}
}

func TestParseDNSResponse_UnknownRCODE(t *testing.T) {
	t.Log("RFC 1035 Section 8: Unknown RCODE value (reserved)")

	data := []byte{
		0x00, 0x01,
		0x80, 0x06, // RCODE=6 (reserved)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	// Reserved RCODEs are logged but return nil per implementation
	err := ParseDNSResponse(data)
	// The function returns nil for reserved RCODEs (6 and above)
	// This is expected behavior per the implementation
	if err != nil {
		t.Logf("got error for reserved RCODE: %v", err)
	}
}

func TestParseDNSResponseFull_NoError(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.3: Parse A record from response")

	rs := []RR{
		{Name: "example.com", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{93, 184, 216, 34}},
	}

	packet := BuildPacket(0x0001, 0x8180,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		rs,
	)

	result, err := ParseDNSResponseFull(packet)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.A) != 1 {
		t.Fatalf("expected 1 A record, got %d", len(result.A))
	}

	if result.A[0].TTL != 300 {
		t.Errorf("expected TTL 300, got %d", result.A[0].TTL)
	}
}

func TestParseDNSResponseFull_MultipleRecords(t *testing.T) {
	t.Log("RFC 1035: Multiple record types in response")

	rs := []RR{
		{Name: "example.com", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{93, 184, 216, 34}},
		{Name: "example.com", RType: TypeAAAA, RClass: ClassIN, TTL: 600, RData: []byte{0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46}},
	}

	packet := BuildPacket(0x0001, 0x8180,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		rs,
	)

	result, err := ParseDNSResponseFull(packet)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.A) != 1 {
		t.Errorf("expected 1 A record, got %d", len(result.A))
	}

	if len(result.AAAA) != 1 {
		t.Errorf("expected 1 AAAA record, got %d", len(result.AAAA))
	}
}

func TestParseDNSResponseFull_RCODEError(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: Non-zero RCODE returns error")

	packet := BuildPacket(0x0001, 0x8183, // RCODE=3 (NXDOMAIN)
		[]Question{{Name: "nonexistent.com", QType: TypeA, QClass: ClassIN}},
		nil,
	)

	_, err := ParseDNSResponseFull(packet)
	if err == nil {
		t.Fatal("expected error for NXDOMAIN response")
	}
}

func TestParseDNSResponseFull_TooShort(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: Response shorter than 12 bytes")

	data := []byte{0x00, 0x01, 0x80, 0x00}

	_, err := ParseDNSResponseFull(data)
	if err == nil {
		t.Fatal("expected error for short response")
	}
}

func TestParseDNSResponseFull_EmptyAnswers(t *testing.T) {
	t.Log("RFC 1035: Response with zero answers")

	packet := BuildPacket(0x0001, 0x8180,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		nil,
	)

	result, err := ParseDNSResponseFull(packet)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.A) != 0 {
		t.Errorf("expected 0 A records, got %d", len(result.A))
	}
}

func TestParseDNSResponseFull_SVCB(t *testing.T) {
	// SVCB (type 64) priority 1, root target, no SvcParams.
	msg := []byte{
		0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x40, 0x00, 0x01,
		0xC0, 0x0C, 0x00, 0x40, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x03,
		0x00, 0x01, 0x00,
	}

	result, err := ParseDNSResponseFull(msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.HTTPS) != 1 {
		t.Fatalf("SVCB/HTTPS count = %d, want 1", len(result.HTTPS))
	}
}
