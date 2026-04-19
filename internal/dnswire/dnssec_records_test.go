package dnswire

import (
	"testing"
)

func TestParseRRSIGRecord_Valid(t *testing.T) {
	t.Log("RFC 4034 Section 3.1: RRSIG record parsing")

	data := []byte{
		0x00, 0x01, // TypeCovered = A
		0x08,                   // Algorithm = RSASHA256
		0x02,                   // Labels = 2
		0x00, 0x00, 0x0E, 0x10, // OriginalTTL = 3600
		0x00, 0x00, 0x00, 0x01, // SignatureExp = 1
		0x00, 0x00, 0x00, 0x00, // SigInception = 0
		0x12, 0x34, // KeyTag
		0x03, 'n', 's', '1', 0x00, // SignersName = "ns1."
		0xDE, 0xAD, 0xBE, 0xEF, // Signature
	}

	rrsig, _, err := ParseRRSIGRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if rrsig.TypeCovered != TypeA {
		t.Errorf("expected TypeCovered %d, got %d", TypeA, rrsig.TypeCovered)
	}

	if rrsig.Algorithm != 8 {
		t.Errorf("expected algorithm 8, got %d", rrsig.Algorithm)
	}

	if rrsig.Labels != 2 {
		t.Errorf("expected labels 2, got %d", rrsig.Labels)
	}

	if rrsig.OriginalTTL != 3600 {
		t.Errorf("expected original TTL 3600, got %d", rrsig.OriginalTTL)
	}

	if rrsig.KeyTag != 0x1234 {
		t.Errorf("expected keytag 0x1234, got 0x%X", rrsig.KeyTag)
	}

	if rrsig.SignersName != "ns1" {
		t.Errorf("expected signer 'ns1', got %s", rrsig.SignersName)
	}
}

func TestParseDSRecord_Valid(t *testing.T) {
	t.Log("RFC 4034 Section 5: DS record parsing")

	data := []byte{
		0x12, 0x34, // KeyTag
		0x08,                   // Algorithm = RSASHA256
		0x02,                   // DigestType = SHA256
		0xDE, 0xAD, 0xBE, 0xEF, // Digest
	}

	ds, _, err := ParseDSRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if ds.KeyTag != 0x1234 {
		t.Errorf("expected keytag 0x1234, got 0x%X", ds.KeyTag)
	}

	if ds.Algorithm != 8 {
		t.Errorf("expected algorithm 8, got %d", ds.Algorithm)
	}

	if ds.DigestType != 2 {
		t.Errorf("expected digest type 2, got %d", ds.DigestType)
	}

	if len(ds.Digest) != 4 {
		t.Errorf("expected digest length 4, got %d", len(ds.Digest))
	}
}

func TestParseDNSKEYRecord_Valid(t *testing.T) {
	t.Log("RFC 4034 Section 2: DNSKEY record parsing")

	data := []byte{
		0x01, 0x00, // Flags = 256 (zone key)
		0x03,                   // Protocol = 3
		0x08,                   // Algorithm = RSASHA256
		0xDE, 0xAD, 0xBE, 0xEF, // PublicKey
	}

	dnskey, _, err := ParseDNSKEYRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if dnskey.Flags != 0x0100 {
		t.Errorf("expected flags 0x0100, got 0x%X", dnskey.Flags)
	}

	if dnskey.Protocol != 3 {
		t.Errorf("expected protocol 3, got %d", dnskey.Protocol)
	}

	if !dnskey.IsZoneKey() {
		t.Error("expected IsZoneKey to be true")
	}

	if dnskey.IsSEP() {
		t.Error("expected IsSEP to be false")
	}
}

func TestParseDNSKEYRecord_SEP(t *testing.T) {
	t.Log("RFC 4034 Section 2: DNSKEY with SEP flag")

	data := []byte{
		0x00, 0x01, // Flags = 1 (SEP)
		0x03,       // Protocol = 3
		0x08,       // Algorithm = RSASHA256
		0xDE, 0xAD, // PublicKey
	}

	dnskey, _, err := ParseDNSKEYRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !dnskey.IsSEP() {
		t.Error("expected IsSEP to be true")
	}
}

func TestParseNSECRecord_Valid(t *testing.T) {
	t.Log("RFC 4034 Section 4: NSEC record parsing")

	data := []byte{
		0x03, 'n', 's', '1', 0x00, // NextDomain = "ns1."
		0x00, // Window = 0
		0x01, // Bitmap length = 1
		0x40, // Bitmap (A record bit set: type 1 = bit 1 = 0x40)
	}

	nsec, _, err := ParseNSECRecord(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if nsec.NextDomain != "ns1" {
		t.Errorf("expected next domain 'ns1', got %s", nsec.NextDomain)
	}

	if len(nsec.TypeBitmap) != 3 {
		t.Errorf("expected bitmap length 3, got %d", len(nsec.TypeBitmap))
	}
}

func TestNSECRecord_CoversType(t *testing.T) {
	t.Log("RFC 4034 Section 4: NSEC CoversType check")

	// Bitmap for A record (type 1) in window 0
	nsec := &NSECRecord{
		NextDomain: "example.com",
		TypeBitmap: []byte{0x00, 0x02, 0x40, 0x00},
	}

	if !nsec.CoversType(TypeA) {
		t.Error("expected CoversType(A) to be true")
	}

	if nsec.CoversType(TypeAAAA) {
		t.Error("expected CoversType(AAAA) to be false")
	}
}

func TestRRSIGRecord_String(t *testing.T) {
	t.Log("RFC 4034 Section 3.1: RRSIG String representation")

	rrsig := &RRSIGRecord{
		TypeCovered: TypeA,
		Algorithm:   8,
		Labels:      2,
		KeyTag:      12345,
		SignersName: "example.com",
	}

	s := rrsig.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}
}
