package dnswire

import (
	"errors"
)

type (
	// MDRecord represents an MD (Mail Destination) record per RFC 1035 Section 3.3.2.
	// OBSOLETE: Superseded by MX records (RFC 974).
	MDRecord struct {
		MADName string
	}

	// MFRecord represents an MF (Mail Forwarder) record per RFC 1035 Section 3.3.3.
	// OBSOLETE: Superseded by MX records (RFC 974).
	MFRecord struct {
		MADName string
	}

	// MBRecord represents an MB (Mailbox) record per RFC 1035 Section 3.3.7.
	// EXPERIMENTAL.
	MBRecord struct {
		MADName string
	}

	// MGRecord represents an MG (Mail Group) record per RFC 1035 Section 3.3.8.
	// EXPERIMENTAL.
	MGRecord struct {
		MGName string
	}

	// MRRecord represents an MR (Mail Rename) record per RFC 1035 Section 3.3.9.
	// EXPERIMENTAL.
	MRRecord struct {
		NEWName string
	}

	// MINFORecord represents an MINFO (Mailbox Information) record per RFC 1035 Section 3.3.14.
	// EXPERIMENTAL.
	MINFORecord struct {
		RMAILBx string
		EMAILBx string
	}
)

// ErrInvalidMailRecord is returned when a mail-related record parsing fails.
var (
	ErrInvalidMailRecord = errors.New("invalid mail record")
)

// ParseMDRecord parses an MD record from DNS response data.
func ParseMDRecord(data []byte, offset int) (*MDRecord, int, error) {
	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	return &MDRecord{MADName: parsed.Name}, parsed.Next, nil
}

// ParseMFRecord parses an MF record from DNS response data.
func ParseMFRecord(data []byte, offset int) (*MFRecord, int, error) {
	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	return &MFRecord{MADName: parsed.Name}, parsed.Next, nil
}

// ParseMBRecord parses an MB record from DNS response data.
func ParseMBRecord(data []byte, offset int) (*MBRecord, int, error) {
	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	return &MBRecord{MADName: parsed.Name}, parsed.Next, nil
}

// ParseMGRecord parses an MG record from DNS response data.
func ParseMGRecord(data []byte, offset int) (*MGRecord, int, error) {
	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	return &MGRecord{MGName: parsed.Name}, parsed.Next, nil
}

// ParseMRRecord parses an MR record from DNS response data.
func ParseMRRecord(data []byte, offset int) (*MRRecord, int, error) {
	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	return &MRRecord{NEWName: parsed.Name}, parsed.Next, nil
}

// ParseMINFORecord parses an MINFO record from DNS response data.
func ParseMINFORecord(data []byte, offset int) (*MINFORecord, int, error) {
	first := ParseDomainName(data, offset)
	if !first.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	offset = first.Next

	second := ParseDomainName(data, offset)
	if !second.OK {
		return nil, offset, ErrInvalidMailRecord
	}

	return &MINFORecord{
		RMAILBx: first.Name,
		EMAILBx: second.Name,
	}, second.Next, nil
}
