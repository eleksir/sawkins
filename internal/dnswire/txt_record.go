package dnswire

import (
	"errors"
)

// ErrInvalidTXT is returned when TXT record parsing fails.
var (
	ErrInvalidTXT = errors.New("invalid TXT record")
)

// ParseTXTRecord parses a TXT record from DNS response RDATA.
// Per RFC 1035 Section 3.3, TXT RDATA contains one or more
// length-prefixed character-strings (1 byte length prefix per string).
func ParseTXTRecord(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, ErrInvalidTXT
	}

	var strings []string

	offset := 0

	for offset < len(data) {
		length := int(data[offset])

		offset++

		if offset+length > len(data) {
			return strings, ErrInvalidTXT
		}

		strings = append(strings, string(data[offset:offset+length]))

		offset += length
	}

	return strings, nil
}
