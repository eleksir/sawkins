package dnswire

import (
	"testing"
)

func TestParseHINFORecord_Valid(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.11: HINFO record parsing")

	data := []byte{
		0x03, 'x', '8', '6', // CPU = "x86"
		0x05, 'L', 'i', 'n', 'u', 'x', // OS = "Linux"
	}

	hinfo, _, err := ParseHINFORecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if hinfo.CPU != "x86" {
		t.Errorf("expected CPU 'x86', got %s", hinfo.CPU)
	}

	if hinfo.OS != "Linux" {
		t.Errorf("expected OS 'Linux', got %s", hinfo.OS)
	}
}

func TestParseHINFORecord_Short(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.11: HINFO record too short")

	data := []byte{0x03}

	_, _, err := ParseHINFORecord(data, 0)
	if err == nil {
		t.Fatal("expected error for short data")
	}
}

func TestParseWKSRecord_Valid(t *testing.T) {
	t.Log("RFC 1035 Section 3.4.2: WKS record parsing")

	data := []byte{
		0xC0, 0xA8, 0x01, 0x01, // Address = 192.168.1.1
		0x06,       // Protocol = 6 (TCP)
		0x80, 0x00, // Bitmap (port 0 = SSH in old convention)
	}

	wks, _, err := ParseWKSRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if wks.Protocol != 6 {
		t.Errorf("expected protocol 6 (TCP), got %d", wks.Protocol)
	}

	if len(wks.Address) != 4 {
		t.Errorf("expected address length 4, got %d", len(wks.Address))
	}
}

func TestWKSRecord_CoversPort(t *testing.T) {
	t.Log("RFC 1035 Section 3.4.2: WKS CoversPort check")

	// Bitmap with bit 0 set (port 0 in the old convention)
	wks := &WKSRecord{
		Address:  []byte{192, 168, 1, 1},
		Protocol: 6,
		Bitmap:   []byte{0x80},
	}

	// Bit 0 of byte 0 corresponds to port 0
	if !wks.CoversPort(0) {
		t.Error("expected CoversPort(0) to be true")
	}
}

func TestParseNULLRecord_Valid(t *testing.T) {
	t.Log("RFC 1035 Section 3.4.5: NULL record parsing")

	data := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	null, _, err := ParseNULLRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(null.Data) != 4 {
		t.Errorf("expected 4 bytes, got %d", len(null.Data))
	}
}

func TestParseNULLRecord_Short(t *testing.T) {
	t.Log("RFC 1035 Section 3.4.5: NULL record too short")

	data := []byte{}

	_, _, err := ParseNULLRecord(data, 0)
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestHINFORecord_String(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.11: HINFO record String representation")

	hinfo := &HINFORecord{
		CPU: "x86",
		OS:  "Linux",
	}

	s := hinfo.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}

func TestWKSRecord_String(t *testing.T) {
	t.Log("RFC 1035 Section 3.4.2: WKS record String representation")

	wks := &WKSRecord{
		Address:  []byte{192, 168, 1, 1},
		Protocol: 6,
		Bitmap:   []byte{0x80},
	}

	s := wks.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}
