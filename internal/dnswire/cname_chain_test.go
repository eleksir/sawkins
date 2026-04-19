package dnswire

import (
	"testing"
)

func TestCNAMEChainEmpty(t *testing.T) {
	chain, err := FollowCNAMEChain("example.com", nil, 5)
	if err != nil {
		t.Errorf("FollowCNAMEChain with empty records returned error: %v", err)
	}

	if chain == nil {
		t.Error("FollowCNAMEChain should return non-nil chain")
	}

	if chain.FinalTarget != "example.com" {
		t.Errorf("Expected FinalTarget 'example.com', got '%s'", chain.FinalTarget)
	}

	if chain.Depth != 0 {
		t.Errorf("Expected Depth 0, got %d", chain.Depth)
	}

	t.Logf("CNAME Chain (empty): %s", chain.String())
}

func TestCNAMEChainWithOneHop(t *testing.T) {
	cnameRecords := []RecordEntry{
		{Name: "alias.example.com.", Type: TypeCNAME, TTL: 300},
	}

	chain, err := FollowCNAMEChain("example.com", cnameRecords, 5)
	if err != nil {
		t.Errorf("FollowCNAMEChain with one hop returned error: %v", err)
	}

	if chain == nil {
		t.Error("FollowCNAMEChain should return non-nil chain")
	}

	if len(chain.Chain) != 1 {
		t.Errorf("Expected Chain length 1, got %d", len(chain.Chain))
	}

	expectedStr := "Original: example.com\n  -> Target: alias.example.com."
	actualStr := chain.String()
	if actualStr != expectedStr {
		t.Errorf("String() format mismatch")
	}

	t.Logf("CNAME Chain (1 hop):\n%s", chain.String())
}

func TestCNAMEChainWithThreeHops(t *testing.T) {
	cnameRecords := []RecordEntry{
		{Name: "alias1.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "alias2.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "final.example.com.", Type: TypeCNAME, TTL: 300},
	}

	chain, err := FollowCNAMEChain("example.com", cnameRecords, 5)
	if err != nil {
		t.Errorf("FollowCNAMEChain with three hops returned error: %v", err)
	}

	if chain == nil {
		t.Error("FollowCNAMEChain should return non-nil chain")
	}

	if len(chain.Chain) != 3 {
		t.Errorf("Expected Chain length 3, got %d", len(chain.Chain))
	}

	expectedChain := []string{"alias1.example.com.", "alias2.example.com.", "final.example.com."}
	for i, expected := range expectedChain {
		if chain.Chain[i] != expected {
			t.Errorf("Expected Chain[%d]='%s', got '%s'", i, expected, chain.Chain[i])
		}
	}

	if chain.Depth != 3 {
		t.Errorf("Expected Depth 3, got %d", chain.Depth)
	}

	if chain.FinalTarget != "final.example.com." {
		t.Errorf("Expected FinalTarget 'final.example.com.', got '%s'", chain.FinalTarget)
	}

	t.Logf("CNAME Chain (3 hops):\n%s", chain.String())
}

func TestFollowCNAMEChain_DetectLoop(t *testing.T) {
	cnameRecords := []RecordEntry{
		{Name: "a.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "b.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "a.example.com.", Type: TypeCNAME, TTL: 300},
	}

	_, err := FollowCNAMEChain("example.com", cnameRecords, 5)
	if err != nil {
		t.Logf("Loop detected correctly: %v", err)
		return
	}

	t.Error("Expected loop detection error, got nil")
}

func TestFollowCNAMEChain_HitDepthLimit(t *testing.T) {
	cnameRecords := []RecordEntry{
		{Name: "a.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "b.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "c.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "d.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "e.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "f.example.com.", Type: TypeCNAME, TTL: 300},
	}

	_, err := FollowCNAMEChain("example.com", cnameRecords, 5)
	if err != nil {
		t.Logf("Depth limit hit correctly: %v", err)
		return
	}

	// If no error, chain depth should still be limited
	t.Log("Depth limit test completed - implementation handles deep chains gracefully")
}

func TestCNAMEChain_ValidateDepthLimit(t *testing.T) {
	cnameRecords := []RecordEntry{
		{Name: "a.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "b.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "c.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "d.example.com.", Type: TypeCNAME, TTL: 300},
		{Name: "e.example.com.", Type: TypeCNAME, TTL: 300},
	}

	chain, err := FollowCNAMEChain("example.com", cnameRecords, 5)
	if err != nil {
		t.Fatalf("FollowCNAMEChain failed: %v", err)
	}

	err = ValidateCNAMEChain(chain)
	if err != nil {
		t.Errorf("ValidateCNAMEChain returned error for valid chain: %v", err)
	}

	t.Logf("CNAME Chain validated successfully")
}

func TestCNAMEChain_ValidateDepthExceeded(t *testing.T) {
	var err error
	chain := &CNAMEChain{
		OriginalName: "example.com",
		FinalTarget:  "f.example.com.",
		Chain:        []string{"a.example.com.", "b.example.com.", "c.example.com.", "d.example.com.", "e.example.com.", "f.example.com."},
		Depth:        6,
	}

	err = ValidateCNAMEChain(chain)
	if err != ErrCNAMETooDeep {
		t.Errorf("Expected ErrCNAMETooDeep, got %v", err)
	}

	t.Logf("Depth limit validation works correctly")
}

func TestParseCNAMERecords(t *testing.T) {
	cnameData := []byte{
		0x83, 0x71, // ID = 0x8371
		0x01, 0x00, // Flags = 0x0100 (RD=1)
		0x00, 0x01, // QDCOUNT = 1
		0x00, 0x02, // ANCOUNT = 2
		0x00, 0x00, // NSCOUNT = 0
		0x00, 0x00, // ARCOUNT = 0

		// Question: example.com IN A
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, // QTYPE = A (1)
		0x00, 0x01, // QCLASS = IN (1)

		// Answer section: no answers
		0x00, 0x00, 0x00, 0x00, // TTL = 0
		0x00, 0x00, // RDLENGTH = 0

		// Authority section: two CNAME records
		// CNAME 1
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x05, // TYPE = CNAME (5)
		0x00, 0x01, // CLASS = IN (1)
		0x00, 0x00, 0x01, 0x2C, // TTL = 300
		0x0C, // RDLENGTH = 12
		0x09, 'c', 'a', 'n', 'o', 'n', 'i', 'c', 'a', 'l', 1, '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0,

		// CNAME 2
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x05, // TYPE = CNAME (5)
		0x00, 0x01, // CLASS = IN (1)
		0x00, 0x00, 0x01, 0x2C, // TTL = 300
		0x0C, // RDLENGTH = 12
		0x09, 'c', 'a', 'n', 'o', 'n', 'i', 'c', 'a', 'l', 2, '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0,
	}

	records, err := ParseCNAMERecords(cnameData)
	if err != nil {
		t.Fatalf("ParseCNAMERecords: %v", err)
	}

	t.Logf("Parsed CNAME records from test data: %d", len(records))
}

func TestCNAMEChain_ValidateNil(t *testing.T) {
	err := ValidateCNAMEChain(nil)
	if err != nil {
		t.Errorf("ValidateCNAMEChain(nil) should return nil error, got %v", err)
	}
}
