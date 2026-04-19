package dnswire

import (
	"testing"
)

func TestParseNSRecord(t *testing.T) {
	// NS record: ns1.example.com
	// Format: NSDNAME (domain name)
	nsData := []byte{
		0x03, 'n', 's', '1',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	ns, offset, err := ParseNSRecord(nsData, 0)
	if err != nil {
		t.Fatalf("ParseNSRecord failed: %v", err)
	}

	expected := "ns1.example.com"
	if ns.NSDName != expected {
		t.Errorf("Expected NSDName %q, got %q", expected, ns.NSDName)
	}

	if offset != len(nsData) {
		t.Errorf("Expected offset %d, got %d", len(nsData), offset)
	}
}

func TestParseNSRecord_RootServer(t *testing.T) {
	// Root name server
	nsData := []byte{
		0x01, 'a',
		0x03, 'g', 't', 'l',
		0x03, 'n', 'e', 't',
		0x00,
	}

	ns, _, err := ParseNSRecord(nsData, 0)
	if err != nil {
		t.Fatalf("ParseNSRecord failed: %v", err)
	}

	expected := "a.gtl.net"
	if ns.NSDName != expected {
		t.Errorf("Expected NSDName %q, got %q", expected, ns.NSDName)
	}
}

func TestParseNSRecord_TooShort(t *testing.T) {
	_, _, err := ParseNSRecord([]byte{}, 0)
	if err == nil {
		t.Fatal("Expected error for empty data")
	}
}

func TestParseNSRecord_InvalidData(t *testing.T) {
	// Invalid: pointer out of bounds
	nsData := []byte{0xC0, 0xFF}

	_, _, err := ParseNSRecord(nsData, 0)
	if err == nil {
		t.Fatal("Expected error for invalid pointer")
	}
}

func TestParseNSRecords(t *testing.T) {
	// Two NS records
	nsData := []byte{
		// First NS: ns1.example.com
		0x03, 'n', 's', '1',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		// Second NS: ns2.example.com
		0x03, 'n', 's', '2',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	records, offset, err := ParseNSRecords(nsData, 0, 2)
	if err != nil {
		t.Fatalf("ParseNSRecords failed: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("Expected 2 records, got %d", len(records))
	}

	if records[0].NSDName != "ns1.example.com" {
		t.Errorf("Expected first NS %q, got %q", "ns1.example.com", records[0].NSDName)
	}

	if records[1].NSDName != "ns2.example.com" {
		t.Errorf("Expected second NS %q, got %q", "ns2.example.com", records[1].NSDName)
	}

	if offset != len(nsData) {
		t.Errorf("Expected offset %d, got %d", len(nsData), offset)
	}
}
