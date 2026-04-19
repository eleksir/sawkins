package dnswire

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestBuildQueryWithID(t *testing.T) {
	t.Log("RFC 9250 Section 4.2.1: DoQ pins the DNS Message ID to 0")

	tests := []struct {
		name string
		id   uint16
	}{
		{name: "zero", id: 0},
		{name: "max", id: 65535},
		{name: "arbitrary", id: 0x1234},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			query := BuildQueryWithID("example.com", TypeA, tc.id)

			if len(query) < 12 {
				t.Fatalf("query too short: %d bytes", len(query))
			}

			if got := binary.BigEndian.Uint16(query[0:2]); got != tc.id {
				t.Fatalf("ID = %d, want %d", got, tc.id)
			}

			if got := binary.BigEndian.Uint16(query[4:6]); got != 1 {
				t.Fatalf("QDCOUNT = %d, want 1", got)
			}
		})
	}
}

func TestBuildQueryUsesRandomID(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: the transaction ID is a 16-bit value (random for UDP/TCP)")

	seen := make(map[uint16]struct{})

	for range 32 {
		query := BuildQuery("example.com", TypeA)
		seen[binary.BigEndian.Uint16(query[0:2])] = struct{}{}
	}

	// 32 random IDs colliding down to one value would indicate the ID is constant.
	if len(seen) == 1 {
		t.Fatal("BuildQuery produced a constant transaction ID")
	}
}

func TestEncodeDecodeLengthPrefixed(t *testing.T) {
	t.Log("RFC 1035 Section 4.2.2 / RFC 7858 Section 3.3 / RFC 9250 Section 4.2: two-octet length field")

	msg := []byte{0x01, 0x02, 0x03}

	framed, err := EncodeLengthPrefixed(msg)
	if err != nil {
		t.Fatalf("EncodeLengthPrefixed failed: %v", err)
	}

	if len(framed) != len(msg)+2 {
		t.Fatalf("framed length = %d, want %d", len(framed), len(msg)+2)
	}

	if got := binary.BigEndian.Uint16(framed[0:2]); got != uint16(len(msg)) {
		t.Fatalf("length field = %d, want %d", got, len(msg))
	}

	decoded, err := DecodeLengthPrefixed(framed)
	if err != nil {
		t.Fatalf("DecodeLengthPrefixed failed: %v", err)
	}

	if string(decoded) != string(msg) {
		t.Fatalf("decoded = %v, want %v", decoded, msg)
	}
}

func TestDecodeLengthPrefixed_Invalid(t *testing.T) {
	tests := []struct {
		name   string
		framed []byte
	}{
		{name: "empty", framed: nil},
		{name: "one byte", framed: []byte{0x00}},
		{name: "zero length", framed: []byte{0x00, 0x00}},
		{name: "declared longer than buffer", framed: []byte{0x00, 0x05, 0x01, 0x02}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeLengthPrefixed(tc.framed); !errors.Is(err, ErrInvalidLengthPrefix) {
				t.Fatalf("got error %v, want %v", err, ErrInvalidLengthPrefix)
			}
		})
	}
}

func TestEncodeLengthPrefixed_TooLarge(t *testing.T) {
	msg := make([]byte, 65536)

	if _, err := EncodeLengthPrefixed(msg); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("got error %v, want %v", err, ErrPacketTooLarge)
	}
}

func TestDecodeLengthPrefixed_TrailingBytesIgnored(t *testing.T) {
	t.Log("RFC 9250: a server may send several responses on one stream")

	framed := append([]byte{0x00, 0x02, 0xAA, 0xBB}, 0xCC, 0xDD)

	decoded, err := DecodeLengthPrefixed(framed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(decoded) != 2 || decoded[0] != 0xAA || decoded[1] != 0xBB {
		t.Fatalf("decoded = %v, want [170 187]", decoded)
	}
}
