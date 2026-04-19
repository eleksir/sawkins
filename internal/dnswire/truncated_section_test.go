package dnswire

import (
	"encoding/binary"
	"errors"
	"testing"
)

// TestParseDNSResponseFull_TruncatedSection covers F-52: an RR count larger than the bytes present is
// a malformed message, not a partial success that may reach the cache.
func TestParseDNSResponseFull_TruncatedSection(t *testing.T) {
	t.Parallel()

	msg := BuildPacket(1, FlagQR, nil, []RR{
		{Name: ".", RType: TypeA, RClass: ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}},
	})
	if msg == nil {
		t.Fatal("BuildPacket() = nil")
	}

	binary.BigEndian.PutUint16(msg[6:8], 2) // ANCOUNT claims two records.

	if _, err := ParseDNSResponseFull(msg); !errors.Is(err, ErrTruncatedSection) {
		t.Fatalf("ParseDNSResponseFull() error = %v, want ErrTruncatedSection", err)
	}
}

// TestParseOptions_TruncatedError covers the option-list half of F-52: an overrunning option is an
// error, not a silently truncated list.
func TestParseOptions_TruncatedError(t *testing.T) {
	t.Parallel()

	data := []byte{
		0x00, 0x03, // Option code.
		0x00, 0x02, // Option length: 2.
		0x01, // Only one data octet.
	}

	if _, err := parseOptions(data); !errors.Is(err, ErrInvalidOPT) {
		t.Fatalf("parseOptions() error = %v, want ErrInvalidOPT", err)
	}
}
