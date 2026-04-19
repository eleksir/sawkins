package dnswire

import (
	"testing"
	"time"
)

func TestNegativeTTL(t *testing.T) {
	t.Parallel()

	if got := NegativeTTL(nxDomainWithSOA(0x1234, 300, 60)); got != 60*time.Second {
		t.Fatalf("NegativeTTL() = %v, want 60s", got)
	}

	if got := NegativeTTL(nxDomainWithSOA(0x1234, 30, 120)); got != 30*time.Second {
		t.Fatalf("NegativeTTL() = %v, want 30s", got)
	}

	if got := NegativeTTL(nxDomainWithSOA(0x1234, 300, 0)); got != 0 {
		t.Fatalf("NegativeTTL() = %v, want 0", got)
	}

	if got := NegativeTTL([]byte{0x00, 0x01}); got != 0 {
		t.Fatalf("NegativeTTL(short) = %v, want 0", got)
	}
}

// TestNegativeTTL_AuthorityTTLMSBIsZero covers F-61: the authority-section SOA TTL must use the same
// RFC 2181 Section 8 rule as every other RR, so a TTL with the MSB set contributes zero.
func TestNegativeTTL_AuthorityTTLMSBIsZero(t *testing.T) {
	t.Parallel()

	if got := NegativeTTL(nxDomainWithSOA(0x1234, 0x80000000, 600)); got != 0 {
		t.Fatalf("NegativeTTL() = %v, want 0", got)
	}
}

// nxDomainWithSOA builds an NXDOMAIN response with one SOA record in the authority section.
func nxDomainWithSOA(id uint16, soaTTL, minimum uint32) []byte {
	header := []byte{
		byte(id >> 8), byte(id), // ID.
		0x81, 0x83, // QR|RD|RA, RCODE 3.
		0x00, 0x00, // QDCOUNT.
		0x00, 0x00, // ANCOUNT.
		0x00, 0x01, // NSCOUNT.
		0x00, 0x00, // ARCOUNT.
	}

	rdata := []byte{
		0x00,                   // MNAME: root.
		0x00,                   // RNAME: root.
		0x00, 0x00, 0x00, 0x01, // SERIAL.
		0x00, 0x00, 0x00, 0x02, // REFRESH.
		0x00, 0x00, 0x00, 0x03, // RETRY.
		0x00, 0x00, 0x00, 0x04, // EXPIRE.
		byte(minimum >> 24), byte(minimum >> 16), byte(minimum >> 8), byte(minimum), // MINIMUM.
	}

	rr := []byte{
		0x00,       // NAME: root.
		0x00, 0x06, // TYPE: SOA.
		0x00, 0x01, // CLASS: IN.
		byte(soaTTL >> 24), byte(soaTTL >> 16), byte(soaTTL >> 8), byte(soaTTL), // TTL.
		0x00, byte(len(rdata)), // RDLENGTH.
	}

	rr = append(rr, rdata...)

	return append(header, rr...)
}

// TestNegativeTTL_MalformedResponseReturnsZero covers F-166: a response that cannot be fully parsed
// must not contribute a negative-cache TTL from a partially parsed SOA.
func TestNegativeTTL_MalformedResponseReturnsZero(t *testing.T) {
	t.Parallel()

	msg := nxDomainWithSOA(0x1234, 300, 60)

	// Claim one additional record without providing a complete one: the authority SOA parses, the
	// message as a whole does not.
	msg[10], msg[11] = 0x00, 0x01
	msg = append(msg, 0x00, 0x00, 0x00)

	if got := NegativeTTL(msg); got != 0 {
		t.Fatalf("NegativeTTL(malformed) = %v, want 0", got)
	}
}
