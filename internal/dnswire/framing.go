package dnswire

import (
	"encoding/binary"
)

// EncodeLengthPrefixed prefixes msg with the two-octet length field that every stream-oriented
// DNS transport requires: RFC 1035 Section 4.2.2 for TCP, RFC 7858 Section 3.3 for DoT, and
// RFC 9250 Section 4.2 for DoQ.
//
// It returns ErrEmptyPacket when msg is empty (a DNS message always has a 12-byte header) and
// ErrPacketTooLarge when msg cannot be described by a 16-bit length field.
func EncodeLengthPrefixed(msg []byte) ([]byte, error) {
	if len(msg) == 0 {
		return nil, ErrEmptyPacket
	}

	if len(msg) > 65535 {
		return nil, ErrPacketTooLarge
	}

	framed := make([]byte, 2+len(msg))

	binary.BigEndian.PutUint16(framed[0:2], uint16(len(msg)&0xFFFF))
	copy(framed[2:], msg)

	return framed, nil
}

// DecodeLengthPrefixed validates the two-octet length field and returns the message it describes.
// Only the first message is returned; trailing bytes are ignored because a DoQ server may send
// several responses on one stream.
//
// It returns ErrInvalidLengthPrefix for a missing, zero, or truncated length field.
func DecodeLengthPrefixed(framed []byte) ([]byte, error) {
	if len(framed) < 2 {
		return nil, ErrInvalidLengthPrefix
	}

	msgLen := int(binary.BigEndian.Uint16(framed[0:2]))
	rest := framed[2:]

	if msgLen == 0 || msgLen > len(rest) {
		return nil, ErrInvalidLengthPrefix
	}

	return rest[:msgLen], nil
}
