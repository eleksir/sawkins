package dnswire

import (
	"encoding/binary"
	"strconv"
)

type (
	// MXRecord represents an MX (Mail Exchange) record per RFC 1035 Section 5.2.
	MXRecord struct {
		Exchange string
		Priority uint16
	}
)

// String returns a formatted representation of the MX record.
func (m *MXRecord) String() string {
	return "MX: priority=" + strconv.Itoa(int(m.Priority)) + ", exchange=" + m.Exchange
}

// ParseMXRecords parses MX records from DNS response RDATA.
// Per RFC 1035 Section 5.2, MX RDATA contains:
//   - PREFERENCE (2 bytes)
//   - EXCHANGE (domain name in wire format)
//
// Note: This function expects data to start at the RDATA portion,
// not at the beginning of the resource record.
func ParseMXRecords(data []byte, offset int) ([]*MXRecord, error) {
	if offset >= len(data) {
		return nil, nil
	}

	if len(data) < offset+2 {
		return nil, ErrTooShort
	}

	var records []*MXRecord

	for offset+2 <= len(data) {
		// Read preference (2 bytes).
		priority := binary.BigEndian.Uint16(data[offset : offset+2])

		offset += 2

		// Parse exchange domain name.
		parsed := ParseDomainName(data, offset)
		if !parsed.OK {
			return nil, ErrInvalidName
		}

		offset = parsed.Next

		records = append(records, &MXRecord{
			Priority: priority,
			Exchange: parsed.Name,
		})

		// If we've consumed all data, stop.
		if offset >= len(data) {
			break
		}
	}

	return records, nil
}
