package dnswire

import (
	"encoding/binary"
	"errors"
)

type (
	// SRVRecord represents an SRV record per RFC 2782.
	SRVRecord struct {
		Target   string
		Priority uint16
		Weight   uint16
		Port     uint16
	}
)

// ErrInvalidSRV is returned when SRV record parsing fails.
var (
	ErrInvalidSRV = errors.New("invalid SRV record")
)

// ParseSRVRecord parses an SRV record from DNS response data.
// SRV record RDATA format: Priority (2) + Weight (2) + Port (2) + Target (domain name).
func ParseSRVRecord(data []byte, offset int) (*SRVRecord, int, error) {
	if offset+6 > len(data) {
		return nil, offset, ErrInvalidSRV
	}

	priority := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	weight := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	port := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidSRV
	}

	return &SRVRecord{
		Priority: priority,
		Weight:   weight,
		Port:     port,
		Target:   parsed.Name,
	}, parsed.Next, nil
}

// ParseSRVRecords parses multiple SRV records from the answer section.
func ParseSRVRecords(data []byte, offset int, count int) ([]*SRVRecord, int, error) {
	var records []*SRVRecord

	for range count {
		if offset >= len(data) {
			break
		}

		rec, newOffset, err := ParseSRVRecord(data, offset)
		if err != nil {
			return records, offset, err
		}

		records = append(records, rec)
		offset = newOffset
	}

	return records, offset, nil
}
