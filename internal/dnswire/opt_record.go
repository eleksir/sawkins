package dnswire

import (
	"encoding/binary"
	"errors"
)

type (
	// OPTRecord represents an EDNS(0) OPT pseudo-RR per RFC 6891 Section 6.1.
	OPTRecord struct {
		Options  []OPTOption
		UDPSize  uint16
		Flags    uint16
		ExtRCODE uint8
		Version  uint8
	}

	// OPTOption represents a single EDNS option per RFC 6891 Section 6.1.3.
	OPTOption struct {
		Data   []byte
		Code   uint16
		Length uint16
	}
)

// ErrInvalidOPT is returned when OPT record parsing fails.
var (
	ErrInvalidOPT = errors.New("invalid OPT pseudo-RR")
	// ErrDuplicateOPT reports more than one OPT record in a message.
	ErrDuplicateOPT = errors.New("multiple OPT records")
	// ErrDuplicatePadding reports more than one EDNS Padding option in an OPT record.
	ErrDuplicatePadding = errors.New("duplicate EDNS padding option")
)

// ParseOPTRecord parses an OPT pseudo-RR whose owner name starts at offset.
func ParseOPTRecord(data []byte, offset int) (*OPTRecord, int, error) {
	return parseOPTRecord(data, offset, len(data))
}

// parseOPTRecord parses an OPT pseudo-RR whose owner starts at nameOffset and whose record ends at
// rrEnd. The owner is required to be the root (RFC 6891 Section 6.1.2) and every fixed field and
// option must fit before rrEnd, so a malformed RR cannot read into the following record (F-50).
func parseOPTRecord(data []byte, nameOffset, rrEnd int) (*OPTRecord, int, error) {
	if nameOffset < 0 || nameOffset >= rrEnd || rrEnd > len(data) {
		return nil, nameOffset, ErrInvalidOPT
	}

	if data[nameOffset] != 0 {
		return nil, nameOffset, ErrInvalidOPT
	}

	offset := nameOffset + 1

	// TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2).
	if offset+10 > rrEnd {
		return nil, offset, ErrInvalidOPT
	}

	optType := binary.BigEndian.Uint16(data[offset : offset+2])
	if optType != TypeOPT {
		return nil, offset, ErrInvalidOPT
	}

	offset += 2

	udpSize := max(binary.BigEndian.Uint16(data[offset:offset+2]), 512)

	offset += 2

	extRcode := data[offset]

	offset++

	version := data[offset]

	offset++

	flags := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	optLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))

	offset += 2

	if offset+optLen > rrEnd {
		return nil, offset, ErrInvalidOPT
	}

	options, err := parseOptions(data[offset : offset+optLen])
	if err != nil {
		return nil, offset, err
	}

	offset += optLen

	return &OPTRecord{
		UDPSize:  udpSize,
		ExtRCODE: extRcode,
		Version:  version,
		Flags:    flags,
		Options:  options,
	}, offset, nil
}

// parseOptions parses EDNS options from OPT record data.
func parseOptions(data []byte) ([]OPTOption, error) {
	var options []OPTOption

	seenPadding := false
	offset := 0

	for offset < len(data) {
		if offset+4 > len(data) {
			return nil, ErrInvalidOPT
		}

		optCode := binary.BigEndian.Uint16(data[offset : offset+2])

		offset += 2

		optLen := binary.BigEndian.Uint16(data[offset : offset+2])

		offset += 2

		if offset+int(optLen) > len(data) {
			return nil, ErrInvalidOPT
		}

		if optCode == OptionPadding {
			// RFC 7830 Section 3: the Padding option occurs at most once per OPT RR.
			if seenPadding {
				return nil, ErrDuplicatePadding
			}

			seenPadding = true
		}

		optData := make([]byte, optLen)
		copy(optData, data[offset:offset+int(optLen)])

		offset += int(optLen)

		options = append(options, OPTOption{
			Code:   optCode,
			Length: optLen,
			Data:   optData,
		})
	}

	return options, nil
}

// DOBit returns true if the DNSSEC OK flag is set.
func (o *OPTRecord) DOBit() bool {
	return o.Flags&0x8000 != 0
}

// SetDOBit sets the DNSSEC OK flag.
func (o *OPTRecord) SetDOBit() {
	o.Flags |= 0x8000
}
