package dnswire

import (
	"testing"
)

func TestParseNAPTRRecord_Valid(t *testing.T) {
	t.Log("RFC 3403: NAPTR record parsing")

	// Build NAPTR RDATA
	// Order (2) + Preference (2) + Flags (1 + "u") + Service (1 + "SIP+E2U") +
	// Regexp (1 + "!") + Replacement (domain name)
	data := []byte{
		0x00, 0x0A, // Order = 10
		0x00, 0x64, // Preference = 100
		0x01, 'u', // Flags = "u"
		0x07, 'S', 'I', 'P', '+', 'E', '2', 'U', // Service = "SIP+E2U"
		0x00,                                                               // Regexp = "" (empty; REPLACEMENT is used)
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, // Replacement = "example.com."
	}

	naptr, _, err := ParseNAPTRRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if naptr.Order != 10 {
		t.Errorf("expected order 10, got %d", naptr.Order)
	}

	if naptr.Preference != 100 {
		t.Errorf("expected preference 100, got %d", naptr.Preference)
	}

	if naptr.Flags != "u" {
		t.Errorf("expected flags 'u', got %s", naptr.Flags)
	}

	if naptr.Service != "SIP+E2U" {
		t.Errorf("expected service 'SIP+E2U', got %s", naptr.Service)
	}

	if naptr.Replacement != "example.com" {
		t.Errorf("expected replacement 'example.com', got %s", naptr.Replacement)
	}
}

func TestParseNAPTRRecord_Short(t *testing.T) {
	t.Log("RFC 3403: NAPTR record too short")

	data := []byte{0x00, 0x01}

	_, _, err := ParseNAPTRRecord(data, 0)
	if err == nil {
		t.Fatal("expected error for short data")
	}
}

func TestNAPTRRecord_String(t *testing.T) {
	t.Log("RFC 3403: NAPTR record String representation")

	naptr := &NAPTRRecord{
		Order:       10,
		Preference:  100,
		Flags:       "u",
		Service:     "E2U+sip",
		Regexp:      "!!!",
		Replacement: "sip.example.com",
	}

	s := naptr.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}
