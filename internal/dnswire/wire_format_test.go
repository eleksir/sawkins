package dnswire

import (
	"bytes"
	"testing"
)

// parseDomainNameTuple adapts ParseDomainName to the tuple form tests assert against.
func parseDomainNameTuple(data []byte, offset int) (string, int, bool) {
	parsed := ParseDomainName(data, offset)

	return parsed.Name, parsed.Next, parsed.OK
}

func TestParseDomainName_OutOfBounds(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Offset beyond data length")

	data := []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e'}

	_, _, ok := parseDomainNameTuple(data, 10)
	if ok {
		t.Fatal("expected failure for out-of-bounds offset")
	}
}

func TestParseDomainName_LabelLengthValidation(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Label length exceeds 63 octets")

	data := make([]byte, 65)
	data[0] = 64 // Label length = 64 (invalid)

	_, _, ok := parseDomainNameTuple(data, 0)
	if ok {
		t.Fatal("expected failure for label too long")
	}
}

func TestParseDomainName_PartialLabel(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Label data truncated")

	data := []byte{0x07, 'e', 'x'} // Claims 7 bytes but only 2 present

	_, _, ok := parseDomainNameTuple(data, 0)
	if ok {
		t.Fatal("expected failure for partial label")
	}
}

func TestParseDomainName_ChainedPointers(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Compression pointer following existing label")

	data := []byte{
		0x03, 'c', 'o', 'm', // Offset 0: "com"
		0x00,                                    // Offset 4: null terminator
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // Offset 5: "example"
		0xC0, 0x00, // Offset 13: pointer to offset 0 ("com")
		0xC0, 0x05, // Offset 15: pointer to offset 5 ("example" + pointer to "com")
	}

	// Pointer at offset 13 points to "com"
	name, offset, ok := parseDomainNameTuple(data, 13)
	if !ok {
		t.Fatal("ParseDomainName failed for pointer")
	}

	if name != "com" {
		t.Errorf("expected 'com', got %q", name)
	}

	if offset != 15 {
		t.Errorf("expected offset 15, got %d", offset)
	}

	// Pointer at offset 15 points to "example" followed by pointer to "com"
	name, offset, ok = parseDomainNameTuple(data, 15)
	if !ok {
		t.Fatal("ParseDomainName failed for second pointer")
	}

	// This should return "example.com" because it follows the chain
	if name != "example.com" {
		t.Errorf("expected 'example.com', got %q", name)
	}
}

func TestParseDomainName_SingleLabel(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Single label domain")

	data := []byte{
		0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
		0x00,
	}

	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("ParseDomainName failed for single label")
	}

	if name != "localhost" {
		t.Errorf("expected 'localhost', got %q", name)
	}

	if offset != len(data) {
		t.Errorf("expected offset %d, got %d", len(data), offset)
	}
}

func TestParseDomainName_LongName(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Long domain name with multiple labels")

	data := []byte{
		0x03, 'w', 'w', 'w',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
	}

	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("ParseDomainName failed for long name")
	}

	if name != "www.example.com" {
		t.Errorf("expected 'www.example.com', got %q", name)
	}

	if offset != len(data) {
		t.Errorf("expected offset %d, got %d", len(data), offset)
	}
}

func TestSkipDomainName_OutOfBounds(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: SkipDomainName with out-of-bounds offset")

	data := []byte{0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e'}

	offset := SkipDomainName(data, 10)
	if offset != 10 {
		t.Errorf("expected offset unchanged (10), got %d", offset)
	}
}

func TestSkipDomainName_NullTerminator(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: SkipDomainName with null terminator")

	data := []byte{0x00, 0x01, 0x02}

	offset := SkipDomainName(data, 0)
	if offset != 1 {
		t.Errorf("expected offset 1, got %d", offset)
	}
}

func TestSkipDomainName_PartialLabel(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: SkipDomainName with partial label")

	data := []byte{0x07, 'e', 'x'} // Claims 7 bytes but only 2 present

	offset := SkipDomainName(data, 0)
	// SkipDomainName advances past the length byte so caller's bounds check catches it
	if offset != 1 {
		t.Errorf("expected offset 1 (advance past length byte), got %d", offset)
	}
}

func TestSkipQuestionSection_OutOfBounds(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.2: SkipQuestionSection with out-of-bounds data")

	data := []byte{0x00, 0x01}

	offset := SkipQuestionSection(data, 0)
	// SkipDomainName returns offset+1 for null terminator, then tries to add 4
	if offset < 1 {
		t.Errorf("expected offset >= 1, got %d", offset)
	}
}

func TestSkipQuestionSection_PartialQuestion(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.2: SkipQuestionSection with partial question")

	data := []byte{
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		0x00, // Only 1 byte of QTYPE instead of 4
	}

	offset := SkipQuestionSection(data, 0)
	// Should skip name but not add 4 for QTYPE+QCLASS since not enough data
	if offset < 12 {
		t.Errorf("expected offset >= 12, got %d", offset)
	}
}

func TestParseTXTStrings_SingleString(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.14: Single TXT character-string (length-prefixed)")

	data := []byte{0x05, 'h', 'e', 'l', 'l', 'o'}
	txts := parseTXTStrings(data)

	if len(txts) != 1 {
		t.Fatalf("expected 1 string, got %d", len(txts))
	}

	if txts[0] != "hello" {
		t.Errorf("expected 'hello', got %q", txts[0])
	}
}

func TestParseTXTStrings_MultipleStrings(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.14: Multiple TXT character-strings")

	data := []byte{0x05, 'h', 'e', 'l', 'l', 'o', 0x05, 'w', 'o', 'r', 'l', 'd'}
	txts := parseTXTStrings(data)

	if len(txts) != 2 {
		t.Fatalf("expected 2 strings, got %d", len(txts))
	}

	if txts[0] != "hello" {
		t.Errorf("expected 'hello', got %q", txts[0])
	}

	if txts[1] != "world" {
		t.Errorf("expected 'world', got %q", txts[1])
	}
}

func TestParseTXTStrings_NoTerminator(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.14: Single TXT character-string (no trailing terminator)")

	data := []byte{0x05, 'h', 'e', 'l', 'l', 'o'}
	txts := parseTXTStrings(data)

	if len(txts) != 1 {
		t.Fatalf("expected 1 string, got %d", len(txts))
	}

	if txts[0] != "hello" {
		t.Errorf("expected 'hello', got %q", txts[0])
	}
}

func TestParseTXTStrings_EmptyData(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.14: Empty TXT RDATA")

	data := []byte{}
	txts := parseTXTStrings(data)

	if len(txts) != 0 {
		t.Errorf("expected 0 strings, got %d", len(txts))
	}
}

func TestParseTXTStrings_ZeroLengthTerminates(t *testing.T) {
	t.Log("RFC 1035 Section 3.3.14: Zero-length string terminates parsing")

	data := []byte{0x05, 'h', 'e', 'l', 'l', 'o', 0x00, 0x05, 'w', 'o', 'r', 'l', 'd'}
	txts := parseTXTStrings(data)

	if len(txts) != 1 {
		t.Fatalf("expected 1 string (zero-length acts as terminator), got %d", len(txts))
	}

	if txts[0] != "hello" {
		t.Errorf("expected 'hello', got %q", txts[0])
	}
}

func TestParseDomainName_CompressionLoopDetection(t *testing.T) {
	t.Log("RFC 1035 Section 6.2: Compression loop detection")

	// Create a self-referencing pointer
	data := []byte{
		0xC0, 0x00, // Pointer to offset 0 (self-referencing)
	}

	_, _, ok := parseDomainNameTuple(data, 0)
	if ok {
		t.Fatal("expected failure for compression loop")
	}
}

func TestParseDomainName_PointerToNull(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.4: Pointer to null terminator")

	data := []byte{
		0x00,       // Offset 0: null terminator
		0xC0, 0x00, // Offset 1: pointer to offset 0
	}

	name, offset, ok := parseDomainNameTuple(data, 1)
	if !ok {
		t.Fatal("ParseDomainName failed for pointer to null")
	}

	if name != "" {
		t.Errorf("expected empty name, got %q", name)
	}

	if offset != 3 {
		t.Errorf("expected offset 3, got %d", offset)
	}
}

func TestParseDomainName_LabelAtMaxSize(t *testing.T) {
	t.Log("RFC 1035 Section 2.3: Label at maximum size (63 octets)")

	data := make([]byte, 65)
	data[0] = 63 // Label length = 63 (max valid)
	for i := 1; i <= 63; i++ {
		data[i] = 'a'
	}
	data[64] = 0x00 // Null terminator

	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatal("ParseDomainName failed for max-size label")
	}

	if len(name) != 63 {
		t.Errorf("expected label length 63, got %d", len(name))
	}

	if offset != 65 {
		t.Errorf("expected offset 65, got %d", offset)
	}
}

func TestParseDomainName_TotalLengthAtMax(t *testing.T) {
	t.Parallel()

	// Labels 63+63+63+61 wire bytes plus the root octet total exactly 255.
	data := buildNameFromLabelLengths(63, 63, 63, 61)

	name, offset, ok := parseDomainNameTuple(data, 0)
	if !ok {
		t.Fatalf("ParseDomainName() rejected a 255-byte name")
	}

	if got := len(name); got != 63+1+63+1+63+1+61 {
		t.Fatalf("name length = %d, want %d", got, 63+1+63+1+63+1+61)
	}

	if offset != len(data) {
		t.Fatalf("offset = %d, want %d", offset, len(data))
	}
}

func TestParseDomainName_TotalLengthExceedsMax(t *testing.T) {
	t.Parallel()

	// Four 63-octet labels need 257 wire bytes including the root octet, over the 255 limit.
	data := buildNameFromLabelLengths(63, 63, 63, 63)

	if _, _, ok := parseDomainNameTuple(data, 0); ok {
		t.Fatalf("ParseDomainName() accepted a 257-byte name")
	}
}

func TestParseDomainName_TotalLengthAccountsForPointer(t *testing.T) {
	t.Parallel()

	// A 63-octet label followed by a pointer to a 63+63+63 label suffix totals 256 wire bytes.
	data := make([]byte, 0, 64+3+192)
	data = append(data, 63)
	data = append(data, bytes.Repeat([]byte{'a'}, 63)...)
	data = append(data, 0xC0, byte(64+2))
	data = append(data, buildNameFromLabelLengths(63, 63, 63)...)

	if _, _, ok := parseDomainNameTuple(data, 0); ok {
		t.Fatalf("ParseDomainName() accepted a name over 255 bytes reached through a pointer")
	}
}

func buildNameFromLabelLengths(lengths ...int) []byte {
	total := 1
	for _, length := range lengths {
		total += 1 + length
	}

	data := make([]byte, 0, total)

	for _, length := range lengths {
		data = append(data, byte(length))
		data = append(data, bytes.Repeat([]byte{'a'}, length)...)
	}

	return append(data, 0x00)
}
