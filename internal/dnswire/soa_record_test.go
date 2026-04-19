package dnswire

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestParseSOARecord_Valid(t *testing.T) {
	t.Log("RFC 1035 Section 5.1: Valid SOA record parsing")

	// Build proper SOA RDATA in wire format
	mname := BuildName("ns1.example.com")
	rname := BuildName("admin.example.com")

	rdata := make([]byte, 0)
	rdata = append(rdata, mname...)
	rdata = append(rdata, rname...)

	// Add numeric fields
	// Serial = 2024010101
	rdata = append(rdata, 0x78, 0xA6, 0x7E, 0xB5)
	// Refresh = 3600
	rdata = append(rdata, 0x00, 0x00, 0x0E, 0x10)
	// Retry = 900
	rdata = append(rdata, 0x00, 0x00, 0x03, 0x84)
	// Expire = 604800
	rdata = append(rdata, 0x00, 0x09, 0x3A, 0x80)
	// Minimum = 86400
	rdata = append(rdata, 0x00, 0x01, 0x51, 0x80)

	soa, err := ParseSOARecord(rdata)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if soa.MNAME != "ns1.example.com" {
		t.Errorf("expected MNAME ns1.example.com, got %s", soa.MNAME)
	}

	if soa.RNAME != "admin.example.com" {
		t.Errorf("expected RNAME admin.example.com, got %s", soa.RNAME)
	}

	if soa.Serial != 0x78A67EB5 {
		t.Errorf("expected serial 0x78A67EB5, got 0x%X", soa.Serial)
	}

	if soa.Refresh != 3600 {
		t.Errorf("expected refresh 3600, got %d", soa.Refresh)
	}

	if soa.Retry != 900 {
		t.Errorf("expected retry 900, got %d", soa.Retry)
	}

	if soa.Expire != 604800 {
		t.Errorf("expected expire 604800, got %d", soa.Expire)
	}

	if soa.Minimum != 86400 {
		t.Errorf("expected minimum 86400, got %d", soa.Minimum)
	}
}

func TestParseSOARecord_TooShort(t *testing.T) {
	t.Log("RFC 1035 Section 5.1: SOA record too short")

	data := []byte{0x00, 0x01, 0x02, 0x03}

	_, err := ParseSOARecord(data)
	if err == nil {
		t.Fatal("expected error for short SOA record")
	}
}

func TestParseSOARecord_InvalidName(t *testing.T) {
	t.Log("RFC 1035 Section 5.1: Invalid MNAME in SOA record")

	// Create 56-byte buffer with invalid compression pointer
	data := make([]byte, 56)
	data[0] = 0xC0 // Invalid compression pointer
	data[1] = 0xFF

	_, err := ParseSOARecord(data)
	if err == nil {
		t.Fatal("expected error for invalid name")
	}
}

func TestExtractSOAFromNXDOMAIN_Valid(t *testing.T) {
	t.Log("RFC 1035: Extract SOA from NXDOMAIN response")

	// Build a proper NXDOMAIN response
	buf := make([]byte, 12)
	buf[0] = 0x00
	buf[1] = 0x01 // ID
	buf[2] = 0x81
	buf[3] = 0x83 // Flags: QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
	buf[4] = 0x00
	buf[5] = 0x01 // QDCOUNT = 1
	buf[6] = 0x00
	buf[7] = 0x00 // ANCOUNT = 0
	buf[8] = 0x00
	buf[9] = 0x01 // NSCOUNT = 1
	buf[10] = 0x00
	buf[11] = 0x00 // ARCOUNT = 0

	// Question: "example.com" Type A Class IN
	// Wire format: 0x07 + "example" + 0x03 + "com" + 0x00 = 13 bytes
	buf = append(buf, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00)
	buf = append(buf, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN

	// Authority section: SOA record
	buf = append(buf, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00)
	buf = append(buf, 0x00, 0x06)             // TYPE = SOA
	buf = append(buf, 0x00, 0x01)             // CLASS = IN
	buf = append(buf, 0x00, 0x00, 0x0E, 0x10) // TTL = 3600

	// SOA RDATA
	soaRdataStart := len(buf)
	buf = append(buf, 0x00, 0x00) // RDLENGTH placeholder

	// MNAME: ns1.example.com
	buf = append(buf, 0x03, 'n', 's', '1', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00)
	// RNAME: admin.example.com
	buf = append(buf, 0x05, 'a', 'd', 'm', 'i', 'n', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00)
	// Serial, Refresh, Retry, Expire, Minimum
	buf = append(buf, 0x00, 0x00, 0x00, 0x01) // Serial
	buf = append(buf, 0x00, 0x00, 0x0E, 0x10) // Refresh = 3600
	buf = append(buf, 0x00, 0x00, 0x03, 0x84) // Retry = 900
	buf = append(buf, 0x00, 0x09, 0x3A, 0x80) // Expire = 604800
	buf = append(buf, 0x00, 0x01, 0x51, 0x80) // Minimum = 86400

	// Fill in RDLENGTH
	rdlength := len(buf) - soaRdataStart - 2
	buf[soaRdataStart] = byte(rdlength >> 8)
	buf[soaRdataStart+1] = byte(rdlength & 0xFF)

	soa, err := ExtractSOAFromNXDOMAIN(buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if soa.MNAME != "ns1.example.com" {
		t.Errorf("expected MNAME ns1.example.com, got %s", soa.MNAME)
	}

	if soa.RNAME != "admin.example.com" {
		t.Errorf("expected RNAME admin.example.com, got %s", soa.RNAME)
	}

	if soa.Refresh != 3600 {
		t.Errorf("expected refresh 3600, got %d", soa.Refresh)
	}
}

func TestExtractSOAFromNXDOMAIN_TooShort(t *testing.T) {
	t.Log("RFC 1996: Packet too short")

	data := []byte{0x00, 0x01, 0x80, 0x00}

	_, err := ExtractSOAFromNXDOMAIN(data)
	if err == nil {
		t.Fatal("expected error for short packet")
	}
}

func TestExtractSOAFromNXDOMAIN_NoAnswers(t *testing.T) {
	t.Log("RFC 1996: No answers in NXDOMAIN")

	packet := BuildPacket(0x0001, 0x8183,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		nil,
	)

	_, err := ExtractSOAFromNXDOMAIN(packet)
	if err == nil {
		t.Fatal("expected error for no answers")
	}
}

func TestExtractSOAFromNXDOMAIN_NotSOA(t *testing.T) {
	t.Log("RFC 1996: Authority section not SOA record")

	packet := BuildPacket(0x0001, 0x8183,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		[]RR{{Name: "example.com", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{1, 2, 3, 4}}},
	)

	// Modify to look like authority section
	binary.BigEndian.PutUint16(packet[6:8], 0)  // ANCOUNT = 0
	binary.BigEndian.PutUint16(packet[8:10], 1) // NSCOUNT = 1

	_, err := ExtractSOAFromNXDOMAIN(packet)
	if err == nil {
		t.Fatal("expected error for non-SOA record")
	}
}

func TestParseDNSResponseFull_SOACompressed(t *testing.T) {
	// V-DNS-RR-SOA-1: MNAME and RNAME are compression pointers into the question name.
	msg := []byte{
		0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x06, 0x00, 0x01,
		0xC0, 0x0C, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x26,
		0x02, 'n', 's', 0xC0, 0x0C,
		0x0A, 'h', 'o', 's', 't', 'm', 'a', 's', 't', 'e', 'r', 0xC0, 0x0C,
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x0E, 0x10,
		0x00, 0x00, 0x02, 0x58,
		0x00, 0x09, 0x3A, 0x80,
		0x00, 0x00, 0x01, 0x2C,
	}

	result, err := ParseDNSResponseFull(msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.SOA) != 1 {
		t.Fatalf("SOA count = %d, want 1", len(result.SOA))
	}

	soa := result.SOA[0]
	if soa.MNAME != "ns.example.com" {
		t.Errorf("MNAME = %q, want %q", soa.MNAME, "ns.example.com")
	}

	if soa.RNAME != "hostmaster.example.com" {
		t.Errorf("RNAME = %q, want %q", soa.RNAME, "hostmaster.example.com")
	}

	if soa.Serial != 1 || soa.Refresh != 3600 || soa.Retry != 600 || soa.Expire != 604800 || soa.Minimum != 300 {
		t.Errorf("numeric fields = %+v", soa)
	}
}

// --- Campaign 15 F-148 regression tests -------------------------------------
//
// RFC 2308 Section 5: the negative-cache TTL is min(SOA RR TTL, SOA.MINIMUM) and the SOA is an
// authority-section record, not necessarily the first one. The DoH NXDOMAIN path reuses
// ExtractSOAFromNXDOMAIN, so it must return the RR TTL and must find the SOA.

func extractSOAFixtureNXDOMAIN(authority ...[]byte) []byte {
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

func extractSOAFixtureRR(rtype uint16, ttl uint32, rdata []byte) []byte {
	rr := []byte{0x00} // NAME: root.
	rr = append(rr,
		byte(rtype>>8), byte(rtype),
		0x00, 0x01, // CLASS IN.
		byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl),
		byte(len(rdata)>>8), byte(len(rdata)),
	)

	return append(rr, rdata...)
}

func extractSOAFixtureSOARData(minimum uint32) []byte {
	rdata := []byte{
		0x00,                   // MNAME root.
		0x00,                   // RNAME root.
		0x00, 0x00, 0x00, 0x01, // SERIAL.
		0x00, 0x00, 0x00, 0x02, // REFRESH.
		0x00, 0x00, 0x00, 0x03, // RETRY.
		0x00, 0x00, 0x00, 0x04, // EXPIRE.
		byte(minimum >> 24), byte(minimum >> 16), byte(minimum >> 8), byte(minimum),
	}

	return rdata
}

func TestExtractSOAFromNXDOMAIN_CapturesRRTTL(t *testing.T) {
	soaRR := extractSOAFixtureRR(TypeSOA, 300, extractSOAFixtureSOARData(60))
	msg := extractSOAFixtureNXDOMAIN(soaRR)

	soa, err := ExtractSOAFromNXDOMAIN(msg)
	if err != nil {
		t.Fatalf("ExtractSOAFromNXDOMAIN() error = %v", err)
	}

	if soa.TTL != 300 {
		t.Errorf("SOA RR TTL = %d, want 300", soa.TTL)
	}

	if soa.Minimum != 60 {
		t.Errorf("SOA MINIMUM = %d, want 60", soa.Minimum)
	}
}

func TestExtractSOAFromNXDOMAIN_SkipsNonSOAAuthority(t *testing.T) {
	nsRR := extractSOAFixtureRR(TypeNS, 300, []byte{0x00})
	soaRR := extractSOAFixtureRR(TypeSOA, 600, extractSOAFixtureSOARData(120))
	msg := extractSOAFixtureNXDOMAIN(nsRR, soaRR)

	soa, err := ExtractSOAFromNXDOMAIN(msg)
	if err != nil {
		t.Fatalf("ExtractSOAFromNXDOMAIN() error = %v (SOA is the second authority RR)", err)
	}

	if soa.TTL != 600 {
		t.Errorf("SOA RR TTL = %d, want 600", soa.TTL)
	}

	if soa.Minimum != 120 {
		t.Errorf("SOA MINIMUM = %d, want 120", soa.Minimum)
	}
}

func TestNegativeTTL_FromNXDOMAINWithLeadingNS(t *testing.T) {
	nsRR := extractSOAFixtureRR(TypeNS, 300, []byte{0x00})
	soaRR := extractSOAFixtureRR(TypeSOA, 600, extractSOAFixtureSOARData(120))
	msg := extractSOAFixtureNXDOMAIN(nsRR, soaRR)

	if got := NegativeTTL(msg); got != 120*time.Second {
		t.Errorf("NegativeTTL() = %v, want 120s", got)
	}
}
