package dnswire

import (
	"encoding/binary"
	"errors"
	"strconv"
)

type (
	// NAPTRRecord represents a NAPTR (Naming Authority Pointer) record per RFC 3403 Section 4.
	NAPTRRecord struct {
		Flags       string
		Service     string
		Regexp      string
		Replacement string
		Order       uint16
		Preference  uint16
	}

	// lengthPrefixed is a parsed character-string and the offset just past it.
	lengthPrefixed struct {
		Value string
		Next  int
	}
)

// ErrInvalidNAPTR is returned when NAPTR record parsing fails.
var (
	ErrInvalidNAPTR = errors.New("invalid NAPTR record")
)

// ParseNAPTRRecord parses a NAPTR record from DNS response data.
// Per RFC 3403 Section 4, NAPTR RDATA contains:
//   - ORDER (2 bytes)
//   - PREFERENCE (2 bytes)
//   - FLAGS (length-prefixed string)
//   - SERVICE (length-prefixed string)
//   - REGEXP (length-prefixed string)
//   - REPLACEMENT (domain name)
func ParseNAPTRRecord(data []byte, offset int) (*NAPTRRecord, int, error) {
	if offset+4 > len(data) {
		return nil, offset, ErrInvalidNAPTR
	}

	order := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	preference := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	flags, err := parseLengthPrefixedString(data, offset)
	if err != nil {
		return nil, offset, err
	}

	offset = flags.Next

	service, err := parseLengthPrefixedString(data, offset)
	if err != nil {
		return nil, offset, err
	}

	offset = service.Next

	regexp, err := parseLengthPrefixedString(data, offset)
	if err != nil {
		return nil, offset, err
	}

	offset = regexp.Next

	if !validateUncompressedName(data, offset) {
		return nil, offset, ErrInvalidNAPTR
	}

	replacement := ParseDomainName(data, offset)
	if !replacement.OK {
		return nil, offset, ErrInvalidNAPTR
	}

	// RFC 3403 Section 4.1: REGEXP and REPLACEMENT are mutually exclusive; when REGEXP is
	// non-empty, REPLACEMENT must be the root name.
	if regexp.Value != "" && replacement.Name != "" {
		return nil, offset, ErrInvalidNAPTR
	}

	return &NAPTRRecord{
		Order:       order,
		Preference:  preference,
		Flags:       flags.Value,
		Service:     service.Value,
		Regexp:      regexp.Value,
		Replacement: replacement.Name,
	}, replacement.Next, nil
}

// parseLengthPrefixedString parses a character-string from DNS wire format.
// Per RFC 1035 Section 3.3, character-strings are length-prefixed (1 byte length).
func parseLengthPrefixedString(data []byte, offset int) (lengthPrefixed, error) {
	if offset >= len(data) {
		return lengthPrefixed{Next: offset}, errors.New("data too short for length-prefixed string")
	}

	length := int(data[offset])
	offset++

	if offset+length > len(data) {
		return lengthPrefixed{Next: offset}, errors.New("length-prefixed string exceeds data")
	}

	return lengthPrefixed{
		Value: string(data[offset : offset+length]),
		Next:  offset + length,
	}, nil
}

// String returns a human-readable representation of the NAPTR record.
func (n *NAPTRRecord) String() string {
	return "NAPTR: order=" + strconv.FormatUint(uint64(n.Order), 10) +
		", pref=" + strconv.FormatUint(uint64(n.Preference), 10) +
		", flags=" + n.Flags + ", service=" + n.Service +
		", regexp=" + n.Regexp + ", replacement=" + n.Replacement
}
