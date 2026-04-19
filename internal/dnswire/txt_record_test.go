package dnswire

import (
	"testing"
)

func TestParseTXTRecord_SingleString(t *testing.T) {
	t.Log("RFC 1035 Section 3.3: TXT record with single string")

	data := []byte{
		0x0B, 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd',
	}

	strings, err := ParseTXTRecord(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(strings) != 1 {
		t.Fatalf("expected 1 string, got %d", len(strings))
	}

	if strings[0] != "hello world" {
		t.Errorf("expected 'hello world', got '%s'", strings[0])
	}
}

func TestParseTXTRecord_MultipleStrings(t *testing.T) {
	t.Log("RFC 1035 Section 3.3: TXT record with multiple strings")

	data := []byte{
		0x05, 'h', 'e', 'l', 'l', 'o',
		0x05, 'w', 'o', 'r', 'l', 'd',
	}

	strings, err := ParseTXTRecord(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(strings) != 2 {
		t.Fatalf("expected 2 strings, got %d", len(strings))
	}

	if strings[0] != "hello" || strings[1] != "world" {
		t.Errorf("unexpected strings: %v", strings)
	}
}

func TestParseTXTRecord_EmptyData(t *testing.T) {
	t.Log("RFC 1035 Section 3.3: TXT record with empty data")

	data := []byte{}

	_, err := ParseTXTRecord(data)
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestParseTXTRecord_Truncated(t *testing.T) {
	t.Log("RFC 1035 Section 3.3: TXT record with truncated string")

	data := []byte{
		0x05, 'h', 'e', 'l', // Length 5 but only 3 bytes
	}

	strings, err := ParseTXTRecord(data)
	if err == nil {
		t.Fatalf("expected error for truncated string, got %q", strings)
	}
}
