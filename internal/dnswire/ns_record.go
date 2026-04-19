package dnswire

import (
	"errors"
)

type (
	// NSRecord represents an NS (Name Server) record per RFC 1035 Section 3.3.
	NSRecord struct {
		NSDName string
	}
)

// ErrInvalidNS is returned when NS record parsing fails.
var (
	ErrInvalidNS = errors.New("invalid NS record")
)

// ParseNSRecord parses an NS record from DNS response data.
// NS record RDATA contains a single domain name (NSDNAME) per RFC 1035 Section 3.3.
func ParseNSRecord(data []byte, offset int) (*NSRecord, int, error) {
	if offset >= len(data) {
		return nil, offset, ErrInvalidNS
	}

	parsed := ParseDomainName(data, offset)
	if !parsed.OK || parsed.Name == "" {
		return nil, offset, ErrInvalidNS
	}

	return &NSRecord{NSDName: parsed.Name}, parsed.Next, nil
}

// ParseNSRecords parses multiple NS records from the answer section.
func ParseNSRecords(data []byte, offset int, count int) ([]*NSRecord, int, error) {
	var records []*NSRecord

	for range count {
		if offset >= len(data) {
			break
		}

		rec, newOffset, err := ParseNSRecord(data, offset)
		if err != nil {
			return records, offset, err
		}

		records = append(records, rec)
		offset = newOffset
	}

	return records, offset, nil
}
