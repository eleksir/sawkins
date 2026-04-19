package doqresolver

import (
	"bytes"
	"testing"
)

// TestReadStreamAll_Bounded covers F-64: a DoQ message is bounded by the 16-bit frame length, so a
// hostile server cannot force unbounded client memory.
func TestReadStreamAll_Bounded(t *testing.T) {
	t.Parallel()

	small, err := readStreamAll(bytes.NewReader([]byte("abc")))
	if err != nil {
		t.Fatalf("readStreamAll(small) error = %v", err)
	}

	if string(small) != "abc" {
		t.Fatalf("readStreamAll(small) = %q, want %q", small, "abc")
	}

	if _, err := readStreamAll(bytes.NewReader(make([]byte, maxDNSMessageSize+2))); err != nil {
		t.Fatalf("readStreamAll(65537) error = %v, want nil (two-octet prefix + 65535-byte message)", err)
	}

	if _, err := readStreamAll(bytes.NewReader(make([]byte, maxDNSMessageSize+3))); err == nil {
		t.Fatal("readStreamAll(65538) = nil error, want a bound error")
	}
}
