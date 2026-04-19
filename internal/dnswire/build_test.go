package dnswire

import (
	"encoding/binary"
	"testing"
)

func TestBuildQuery(t *testing.T) {
	query := BuildQuery("example.com", TypeA)

	if len(query) < 12 {
		t.Fatalf("Query too short: %d bytes", len(query))
	}

	// Check QR bit is 0 (query)
	flags := binary.BigEndian.Uint16(query[2:4])
	if flags&FlagQR != 0 {
		t.Error("QR bit should be 0 for query")
	}

	// Check RD bit is set
	if flags&FlagRD == 0 {
		t.Error("RD bit should be set")
	}

	// Check QDCOUNT = 1
	qdcount := binary.BigEndian.Uint16(query[4:6])
	if qdcount != 1 {
		t.Errorf("QDCOUNT = %d, want 1", qdcount)
	}

	// Check ANCOUNT = 0
	ancount := binary.BigEndian.Uint16(query[6:8])
	if ancount != 0 {
		t.Errorf("ANCOUNT = %d, want 0", ancount)
	}
}

func TestBuildQuery_TrailingDot(t *testing.T) {
	query1 := BuildQuery("example.com.", TypeA)
	query2 := BuildQuery("example.com", TypeA)

	if len(query1) != len(query2) {
		t.Errorf("Trailing dot should be ignored: %d vs %d", len(query1), len(query2))
	}
}

func TestBuildQuery_RandomID(t *testing.T) {
	ids := make(map[uint16]bool)
	for i := 0; i < 100; i++ {
		query := BuildQuery("example.com", TypeA)
		id := binary.BigEndian.Uint16(query[0:2])
		ids[id] = true
	}

	// Should have some variation (at least 50 unique IDs)
	if len(ids) < 50 {
		t.Errorf("Only %d unique IDs in 100 queries", len(ids))
	}
}

func TestBuildQuery_AAAA(t *testing.T) {
	query := BuildQuery("example.com", TypeAAAA)

	// Find question section
	offset := 12
	for offset < len(query) && query[offset] != 0 {
		offset++
	}
	offset += 1 // Skip null terminator

	if offset+4 > len(query) {
		t.Fatal("Question section too short")
	}

	qtype := binary.BigEndian.Uint16(query[offset : offset+2])
	if qtype != TypeAAAA {
		t.Errorf("QTYPE = %d, want %d (AAAA)", qtype, TypeAAAA)
	}

	qclass := binary.BigEndian.Uint16(query[offset+2 : offset+4])
	if qclass != ClassIN {
		t.Errorf("QCLASS = %d, want %d (IN)", qclass, ClassIN)
	}
}

func TestQueryID(t *testing.T) {
	ids := make(map[uint16]bool)
	for i := 0; i < 100; i++ {
		id := QueryID()
		ids[id] = true
	}

	if len(ids) < 50 {
		t.Errorf("Only %d unique IDs in 100 calls", len(ids))
	}
}

func TestParseDomainName(t *testing.T) {
	// Simple name: example.com
	data := []byte{
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("ParseDomainName failed")
	}

	if name != "example.com" {
		t.Errorf("Expected %q, got %q", "example.com", name)
	}

	if offset != len(data) {
		t.Errorf("Expected offset %d, got %d", len(data), offset)
	}
}

func TestParseDomainName_CompressionPointer(t *testing.T) {
	// Name with compression pointer pointing to offset 0
	data := []byte{
		// Offset 0: "example.com"
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		// Offset 13: "www" + pointer to offset 0
		0x03, 'w', 'w', 'w',
		0xC0, 0x00, // Pointer to offset 0
	}

	name, offset, ok := parseDomainNameTuple(data, 13)
	if !ok {
		t.Fatal("ParseDomainName with pointer failed")
	}

	expected := "www.example.com"
	if name != expected {
		t.Errorf("Expected %q, got %q", expected, name)
	}

	if offset != 19 {
		t.Errorf("Expected offset 19, got %d", offset)
	}
}

func TestParseDomainName_Empty(t *testing.T) {
	data := []byte{0x00}

	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("ParseDomainName failed for empty name")
	}

	if name != "" {
		t.Errorf("Expected empty name, got %q", name)
	}

	if offset != 1 {
		t.Errorf("Expected offset 1, got %d", offset)
	}
}

func TestParseDomainName_InvalidPointer(t *testing.T) {
	// Pointer out of bounds
	data := []byte{0xC0, 0xFF}

	_, _, ok := parseDomainNameTuple(data, 0)
	if ok {
		t.Fatal("Expected failure for invalid pointer")
	}
}

func TestSkipDomainName(t *testing.T) {
	data := []byte{
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	offset := SkipDomainName(data, 0)
	if offset != len(data) {
		t.Errorf("Expected offset %d, got %d", len(data), offset)
	}
}

func TestSkipDomainName_Pointer(t *testing.T) {
	data := []byte{0xC0, 0x0C} // Pointer to offset 12

	offset := SkipDomainName(data, 0)
	if offset != 2 {
		t.Errorf("Expected offset 2 for pointer, got %d", offset)
	}
}

func TestSkipQuestionSection(t *testing.T) {
	// Question: example.com, Type A, Class IN
	data := []byte{
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		0x00, 0x01, // QTYPE = A
		0x00, 0x01, // QCLASS = IN
	}

	offset := SkipQuestionSection(data, 0)
	if offset != len(data) {
		t.Errorf("Expected offset %d, got %d", len(data), offset)
	}
}

func TestBuildPacket_Minimal(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.2: Minimal packet with no questions or answers")

	packet := BuildPacket(0x1234, 0, nil, nil)

	if len(packet) != 12 {
		t.Errorf("expected 12 bytes, got %d", len(packet))
	}

	id := binary.BigEndian.Uint16(packet[0:2])
	if id != 0x1234 {
		t.Errorf("expected ID 0x1234, got 0x%04x", id)
	}

	qdcount := binary.BigEndian.Uint16(packet[4:6])
	if qdcount != 0 {
		t.Errorf("expected QDCOUNT 0, got %d", qdcount)
	}

	ancount := binary.BigEndian.Uint16(packet[6:8])
	if ancount != 0 {
		t.Errorf("expected ANCOUNT 0, got %d", ancount)
	}
}

func TestBuildPacket_WithQuestion(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.2: Packet with question section")

	packet := BuildPacket(0x0001, FlagRD,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		nil,
	)

	if len(packet) < 12 {
		t.Fatalf("packet too short: %d bytes", len(packet))
	}

	qdcount := binary.BigEndian.Uint16(packet[4:6])
	if qdcount != 1 {
		t.Errorf("expected QDCOUNT 1, got %d", qdcount)
	}
}

func TestBuildPacket_WithAnswer(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.3: Packet with answer section")

	rr := RR{
		Name:   "example.com",
		RType:  TypeA,
		RClass: ClassIN,
		TTL:    300,
		RData:  []byte{93, 184, 216, 34},
	}

	packet := BuildPacket(0x0001, FlagAA|FlagRD,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		[]RR{rr},
	)

	if len(packet) < 12 {
		t.Fatalf("packet too short: %d bytes", len(packet))
	}

	ancount := binary.BigEndian.Uint16(packet[6:8])
	if ancount != 1 {
		t.Errorf("expected ANCOUNT 1, got %d", ancount)
	}

	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&FlagAA == 0 {
		t.Error("expected AA flag to be set")
	}
}

func TestBuildPacket_MultipleAnswers(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.3: Packet with multiple answer records")

	rrs := []RR{
		{Name: "example.com", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{93, 184, 216, 34}},
		{Name: "example.com", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{93, 184, 216, 35}},
	}

	packet := BuildPacket(0x0001, 0,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		rrs,
	)

	ancount := binary.BigEndian.Uint16(packet[6:8])
	if ancount != 2 {
		t.Errorf("expected ANCOUNT 2, got %d", ancount)
	}
}

func TestBuildName_Root(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Root domain name")

	data := BuildName(".")
	if len(data) != 1 || data[0] != 0x00 {
		t.Errorf("expected [0x00], got %v", data)
	}
}

func TestBuildName_Empty(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Empty domain name")

	data := BuildName("")
	if len(data) != 1 || data[0] != 0x00 {
		t.Errorf("expected [0x00], got %v", data)
	}
}

func TestBuildName_SingleLabel(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Single label")

	data := BuildName("localhost")
	expected := []byte{0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00}

	if len(data) != len(expected) {
		t.Errorf("expected %d bytes, got %d", len(expected), len(data))
	}

	for i := range expected {
		if data[i] != expected[i] {
			t.Errorf("byte %d: expected 0x%02x, got 0x%02x", i, expected[i], data[i])
		}
	}
}

func TestBuildName_TrailingDot(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Trailing dot removed")

	data1 := BuildName("example.com.")
	data2 := BuildName("example.com")

	if len(data1) != len(data2) {
		t.Errorf("trailing dot should be ignored: %d vs %d bytes", len(data1), len(data2))
	}
}

func TestBuildName_MultipleLabels(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Multiple labels")

	data := BuildName("www.example.com")
	expected := []byte{
		0x03, 'w', 'w', 'w',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	if len(data) != len(expected) {
		t.Errorf("expected %d bytes, got %d", len(expected), len(data))
	}

	for i := range expected {
		if data[i] != expected[i] {
			t.Errorf("byte %d: expected 0x%02x, got 0x%02x", i, expected[i], data[i])
		}
	}
}

func TestBuildName_RoundTrip(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: BuildName and ParseDomainName round trip")

	names := []string{
		"example.com",
		"www.example.com",
		"a.b.c.d.example.com",
		"localhost",
	}

	for _, name := range names {
		data := BuildName(name)
		parsed, _, ok := parseDomainNameTuple(data, 0)
		if !ok {
			t.Errorf("ParseDomainName failed for %q", name)
			continue
		}

		if parsed != name {
			t.Errorf("round trip failed for %q: got %q", name, parsed)
		}
	}
}

func TestBuildPacket_NSCountZero(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: NSCOUNT always zero in BuildPacket")

	packet := BuildPacket(0x0001, 0,
		[]Question{{Name: "example.com", QType: TypeA, QClass: ClassIN}},
		[]RR{{Name: "example.com", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{1, 2, 3, 4}}},
	)

	nscount := binary.BigEndian.Uint16(packet[8:10])
	if nscount != 0 {
		t.Errorf("expected NSCOUNT 0, got %d", nscount)
	}
}

func TestBuildPacket_ARCountZero(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: ARCOUNT always zero in BuildPacket")

	packet := BuildPacket(0x0001, 0, nil, nil)

	arcount := binary.BigEndian.Uint16(packet[10:12])
	if arcount != 0 {
		t.Errorf("expected ARCOUNT 0, got %d", arcount)
	}
}
