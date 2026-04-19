package dnswire

import (
	"errors"
	"testing"
	"time"
)

// FuzzParseDNSResponseFull asserts that the full DNS response parser never panics on arbitrary
// input. The parser reads attacker-controlled wire bytes, so a panic or an out-of-bounds slice is a
// remote denial-of-service. RFC 1035 Section 4.1 defines the input; anything else must be rejected
// or ignored, never crash.
func FuzzParseDNSResponseFull(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add(make([]byte, 12))
	f.Add(buildResponseHeader(0x8180, 0, 0, 0, 0))
	f.Add(BuildQuery("example.com", TypeA))
	f.Add(buildOPTOwnerResponse([]byte{0xC0, 0x09}))
	f.Add(buildOPTOwnerResponse([]byte{0x01, 'a', 0x00}))

	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()

		result, err := ParseDNSResponseFull(data)
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("ParseDNSResponseFull took %s for %d bytes", elapsed, len(data))
		}

		_ = result
		_ = err
	})
}

// FuzzParseDNSResponse asserts that the RCODE parser never panics on arbitrary input.
func FuzzParseDNSResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add(buildResponseHeader(0x8180, 0, 0, 0, 0))
	f.Add(buildResponseHeader(0x8183, 0, 0, 0, 0))

	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseDNSResponse(data)
	})
}

// FuzzParseDomainName asserts that the compressed-name parser never panics and always terminates.
// The offset argument is clamped into the valid range so the fuzzer can exercise every start
// position without tripping the bounds check itself.
func FuzzParseDomainName(f *testing.F) {
	f.Add([]byte{}, 0)
	f.Add([]byte{0}, 0)
	f.Add([]byte{0xC0, 0x00}, 0)
	f.Add([]byte{0x03, 'a', 'b', 'c', 0x00}, 0)
	f.Add([]byte{0xC0, 0x0C}, 0)

	f.Fuzz(func(t *testing.T, data []byte, offset int) {
		if offset < 0 {
			offset = 0
		}

		if offset > len(data) {
			offset = len(data)
		}

		name, next, ok := parseDomainNameTuple(data, offset)
		_ = name

		if ok && next < 0 {
			t.Fatalf("ParseDomainName returned a negative offset %d for %d-byte input", next, len(data))
		}
	})
}

// FuzzDecodeLengthPrefixed asserts that the length-prefixed frame decoder never panics and never
// returns a slice longer than the input. RFC 1035 Section 4.2.2 and RFC 9250 Section 4.2 define the
// two-octet length prefix.
func FuzzDecodeLengthPrefixed(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x00, 0x00})
	f.Add([]byte{0x00, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, framed []byte) {
		msg, err := DecodeLengthPrefixed(framed)
		if err != nil {
			return
		}

		if len(msg) > len(framed) {
			t.Fatalf("decoded message (%d bytes) exceeds input (%d bytes)", len(msg), len(framed))
		}
	})
}

// FuzzEncodeDecodeLengthPrefixed asserts the round-trip property of the length-prefix codec for
// every input small enough to be represented by a 16-bit length field.
func FuzzEncodeDecodeLengthPrefixed(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{'a'})
	f.Add([]byte("hello world"))

	f.Fuzz(func(t *testing.T, msg []byte) {
		if len(msg) == 0 {
			if _, err := EncodeLengthPrefixed(msg); !errors.Is(err, ErrEmptyPacket) {
				t.Fatalf("expected ErrEmptyPacket for empty input, got %v", err)
			}

			return
		}

		if len(msg) > 65535 {
			t.Skip("input exceeds the 16-bit length field")
		}

		framed, err := EncodeLengthPrefixed(msg)
		if err != nil {
			t.Fatalf("EncodeLengthPrefixed(%d bytes) failed: %v", len(msg), err)
		}

		decoded, err := DecodeLengthPrefixed(framed)
		if err != nil {
			t.Fatalf("DecodeLengthPrefixed failed for %d-byte payload: %v", len(msg), err)
		}

		if string(decoded) != string(msg) {
			t.Fatalf("round-trip mismatch: got %d bytes, want %d", len(decoded), len(msg))
		}
	})
}

// FuzzBuildName asserts that the name builder never panics on arbitrary input.
func FuzzBuildName(f *testing.F) {
	f.Add("")
	f.Add("example.com")
	f.Add("a.b.c.d")
	f.Add(".")

	f.Fuzz(func(t *testing.T, name string) {
		_ = BuildName(name)
	})
}

// buildResponseHeader assembles a 12-byte DNS header for the fuzz seeds.
func buildResponseHeader(flags uint16, qd, an, ns, ar uint16) []byte {
	h := make([]byte, 12)
	h[0] = 0x12
	h[1] = 0x34
	h[2] = byte(flags >> 8)
	h[3] = byte(flags)
	h[4] = byte(qd >> 8)
	h[5] = byte(qd)
	h[6] = byte(an >> 8)
	h[7] = byte(an)
	h[8] = byte(ns >> 8)
	h[9] = byte(ns)
	h[10] = byte(ar >> 8)
	h[11] = byte(ar)

	return h
}
