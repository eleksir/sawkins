package dnswire

import (
	"testing"
)

func TestParseSRVRecord(t *testing.T) {
	// SRV record for _sip._tcp.example.com
	// Priority: 10, Weight: 60, Port: 5060, Target: sipserver.example.com
	srvData := []byte{
		0x00, 0x0A, // Priority: 10
		0x00, 0x3C, // Weight: 60
		0x13, 0xC4, // Port: 5060
		// Target: sipserver.example.com
		0x09, 's', 'i', 'p', 's', 'e', 'r', 'v', 'e', 'r',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	srv, offset, err := ParseSRVRecord(srvData, 0)
	if err != nil {
		t.Fatalf("ParseSRVRecord failed: %v", err)
	}

	if srv.Priority != 10 {
		t.Errorf("Expected Priority 10, got %d", srv.Priority)
	}

	if srv.Weight != 60 {
		t.Errorf("Expected Weight 60, got %d", srv.Weight)
	}

	if srv.Port != 5060 {
		t.Errorf("Expected Port 5060, got %d", srv.Port)
	}

	expected := "sipserver.example.com"
	if srv.Target != expected {
		t.Errorf("Expected Target %q, got %q", expected, srv.Target)
	}

	if offset != len(srvData) {
		t.Errorf("Expected offset %d, got %d", len(srvData), offset)
	}
}

func TestParseSRVRecord_ZeroValues(t *testing.T) {
	// SRV with zero priority/weight
	srvData := []byte{
		0x00, 0x00, // Priority: 0
		0x00, 0x00, // Weight: 0
		0x00, 0x50, // Port: 80
		// Target: www.example.com
		0x03, 'w', 'w', 'w',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	srv, _, err := ParseSRVRecord(srvData, 0)
	if err != nil {
		t.Fatalf("ParseSRVRecord failed: %v", err)
	}

	if srv.Priority != 0 {
		t.Errorf("Expected Priority 0, got %d", srv.Priority)
	}

	if srv.Weight != 0 {
		t.Errorf("Expected Weight 0, got %d", srv.Weight)
	}

	if srv.Port != 80 {
		t.Errorf("Expected Port 80, got %d", srv.Port)
	}
}

func TestParseSRVRecord_MaxValues(t *testing.T) {
	// SRV with maximum values
	srvData := []byte{
		0xFF, 0xFF, // Priority: 65535
		0xFF, 0xFF, // Weight: 65535
		0xFF, 0xFF, // Port: 65535
		// Target: example.com
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	srv, _, err := ParseSRVRecord(srvData, 0)
	if err != nil {
		t.Fatalf("ParseSRVRecord failed: %v", err)
	}

	if srv.Priority != 65535 {
		t.Errorf("Expected Priority 65535, got %d", srv.Priority)
	}

	if srv.Weight != 65535 {
		t.Errorf("Expected Weight 65535, got %d", srv.Weight)
	}

	if srv.Port != 65535 {
		t.Errorf("Expected Port 65535, got %d", srv.Port)
	}
}

func TestParseSRVRecord_TooShort(t *testing.T) {
	// Only 5 bytes, need at least 6
	srvData := []byte{0x00, 0x0A, 0x00, 0x3C, 0x13}

	_, _, err := ParseSRVRecord(srvData, 0)
	if err == nil {
		t.Fatal("Expected error for too short data")
	}
}

func TestParseSRVRecord_InvalidTarget(t *testing.T) {
	// Valid header but invalid target (pointer out of bounds)
	srvData := []byte{
		0x00, 0x0A, // Priority: 10
		0x00, 0x3C, // Weight: 60
		0x13, 0xC4, // Port: 5060
		0xC0, 0xFF, // Invalid pointer
	}

	_, _, err := ParseSRVRecord(srvData, 0)
	if err == nil {
		t.Fatal("Expected error for invalid target")
	}
}

func TestParseSRVRecords(t *testing.T) {
	// Two SRV records
	srvData := []byte{
		// First SRV: Priority 10, Weight 60, Port 5060, Target: sip1.example.com
		0x00, 0x0A, // Priority: 10
		0x00, 0x3C, // Weight: 60
		0x13, 0xC4, // Port: 5060
		0x04, 's', 'i', 'p', '1',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		// Second SRV: Priority 20, Weight 40, Port 5060, Target: sip2.example.com
		0x00, 0x14, // Priority: 20
		0x00, 0x28, // Weight: 40
		0x13, 0xC4, // Port: 5060
		0x04, 's', 'i', 'p', '2',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	records, offset, err := ParseSRVRecords(srvData, 0, 2)
	if err != nil {
		t.Fatalf("ParseSRVRecords failed: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("Expected 2 records, got %d", len(records))
	}

	if records[0].Priority != 10 {
		t.Errorf("Expected first Priority 10, got %d", records[0].Priority)
	}

	if records[0].Target != "sip1.example.com" {
		t.Errorf("Expected first Target %q, got %q", "sip1.example.com", records[0].Target)
	}

	if records[1].Priority != 20 {
		t.Errorf("Expected second Priority 20, got %d", records[1].Priority)
	}

	if records[1].Target != "sip2.example.com" {
		t.Errorf("Expected second Target %q, got %q", "sip2.example.com", records[1].Target)
	}

	if offset != len(srvData) {
		t.Errorf("Expected offset %d, got %d", len(srvData), offset)
	}
}

func TestParseSRVRecord_RootTarget(t *testing.T) {
	t.Parallel()

	// Priority 0, Weight 0, Port 0, Target "." (root): the "service unavailable" form of RFC 2782.
	data := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

	rec, _, err := ParseSRVRecord(data, 0)
	if err != nil {
		t.Fatalf("ParseSRVRecord() error = %v, want nil", err)
	}

	if rec.Target != "" {
		t.Fatalf("Target = %q, want root (empty)", rec.Target)
	}
}
