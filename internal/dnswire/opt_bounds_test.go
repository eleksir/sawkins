package dnswire

import (
	"errors"
	"testing"
)

// TestParseOPTRecord_OwnerBoundary reproduces F-50 at the exported parser: a non-root or overlong
// owner name must be rejected, never read past the record (RFC 6891 Section 6.1.2 requires root).
func TestParseOPTRecord_OwnerBoundary(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"overlong label owner": append([]byte{8, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 0}, 0x00, 0x29),
		"compressed owner":     {0xC0, 0x0C, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	}

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, _, err := ParseOPTRecord(data, 0); !errors.Is(err, ErrInvalidOPT) {
				t.Fatalf("ParseOPTRecord() error = %v, want ErrInvalidOPT", err)
			}
		})
	}
}

// TestParseDNSResponseFull_NonRootOPTOwner reproduces F-50 through the response parser: a pointer- or
// label-terminated OPT owner previously re-anchored the parse at the wrong offset and sliced past the
// message. It must be a parse error, never a panic.
func TestParseDNSResponseFull_NonRootOPTOwner(t *testing.T) {
	t.Parallel()

	cases := map[string][]byte{
		"pointer owner": buildOPTOwnerResponse([]byte{0xC0, 0x09}),
		"label owner":   buildOPTOwnerResponse([]byte{0x01, 'a', 0x00}),
	}

	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParseDNSResponseFull(msg); !errors.Is(err, ErrInvalidOPT) {
				t.Fatalf("ParseDNSResponseFull() error = %v, want ErrInvalidOPT", err)
			}
		})
	}
}

// buildOPTOwnerResponse assembles one additional-section OPT RR with the given owner encoding.
func buildOPTOwnerResponse(owner []byte) []byte {
	msg := buildResponseHeader(0x8180, 0, 0, 0, 1)

	msg = append(msg, owner...)
	msg = append(msg, 0x00, 0x29)             // TYPE OPT.
	msg = append(msg, 0x10, 0x00)             // CLASS (UDP size 4096).
	msg = append(msg, 0x00, 0x00, 0x00, 0x00) // TTL.
	msg = append(msg, 0x00, 0x00)             // RDLENGTH.

	return msg
}
