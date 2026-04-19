package dnswire

import (
	"testing"
)

func TestParseMXRecords_Single(t *testing.T) {
	t.Log("RFC 1035 Section 5.2: Single MX record parsing")

	// Build MX RDATA: priority + exchange domain name
	exchange := BuildName("mail.example.com")
	rdata := make([]byte, 0, 2+len(exchange))
	rdata = append(rdata, 0x00, 0x0A) // Priority = 10
	rdata = append(rdata, exchange...)

	records, err := ParseMXRecords(rdata, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}

	if records[0].Priority != 10 {
		t.Errorf("expected priority 10, got %d", records[0].Priority)
	}

	if records[0].Exchange != "mail.example.com" {
		t.Errorf("expected exchange mail.example.com, got %s", records[0].Exchange)
	}
}

func TestParseMXRecords_Multiple(t *testing.T) {
	t.Log("RFC 1035 Section 5.2: Multiple MX records in RDATA")

	exchange1 := BuildName("mail1.example.com")
	rdata := make([]byte, 0)
	rdata = append(rdata, 0x00, 0x0A) // Priority = 10
	rdata = append(rdata, exchange1...)

	exchange2 := BuildName("mail2.example.com")
	rdata = append(rdata, 0x00, 0x14) // Priority = 20
	rdata = append(rdata, exchange2...)

	records, err := ParseMXRecords(rdata, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	if records[0].Priority != 10 || records[0].Exchange != "mail1.example.com" {
		t.Errorf("unexpected first record: %+v", records[0])
	}

	if records[1].Priority != 20 || records[1].Exchange != "mail2.example.com" {
		t.Errorf("unexpected second record: %+v", records[1])
	}
}

func TestParseMXRecords_TooShort(t *testing.T) {
	t.Log("RFC 1035 Section 5.2: Packet too short")

	data := []byte{0x00, 0x01, 0x80, 0x00}

	_, err := ParseMXRecords(data, 0)
	if err == nil {
		t.Fatal("expected error for short packet")
	}
}

func TestParseMXRecords_EmptyData(t *testing.T) {
	t.Log("RFC 1035 Section 5.2: Empty data returns no records")

	data := []byte{
		0x00, 0x01, // ID
		0x81, 0x80, // Flags
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}

	records, err := ParseMXRecords(data, 12)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(records) != 0 {
		t.Errorf("expected 0 records, got %d", len(records))
	}
}

func TestMXRecord_String(t *testing.T) {
	t.Log("RFC 1035 Section 5.2: MXRecord String representation")

	mx := &MXRecord{
		Priority: 10,
		Exchange: "mail.example.com",
	}

	str := mx.String()
	if str == "" {
		t.Fatal("expected non-empty string")
	}
}
