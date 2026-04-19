package dnswire

import (
	"encoding/binary"
	"errors"
	"testing"
)

// TestParseDNSResponseFull_TruncatedQuestion reproduces F-134: a declared QDCOUNT whose question
// bytes are absent was accepted as an empty NOERROR answer.
func TestParseDNSResponseFull_TruncatedQuestion(t *testing.T) {
	data := make([]byte, 12)
	binary.BigEndian.PutUint16(data[4:6], 1) // QDCOUNT = 1, but no question follows.

	if _, err := ParseDNSResponseFull(data); !errors.Is(err, ErrTruncatedSection) {
		t.Fatalf("ParseDNSResponseFull() error = %v, want ErrTruncatedSection", err)
	}
}

// TestParseDNSResponseFull_PartialQuestion covers the QTYPE/QCLASS half of the same contract.
func TestParseDNSResponseFull_PartialQuestion(t *testing.T) {
	// Header + root name + one QTYPE octet (QCLASS is missing).
	data := make([]byte, 15)
	binary.BigEndian.PutUint16(data[4:6], 1)

	if _, err := ParseDNSResponseFull(data); !errors.Is(err, ErrTruncatedSection) {
		t.Fatalf("ParseDNSResponseFull() error = %v, want ErrTruncatedSection", err)
	}
}
