package dnswire

import (
	"encoding/binary"
	"errors"
)

// ParseSOARecord parses an SOA record from the RDATA portion.
// Per RFC 1035 Section 5.1, SOA records contain:
//   - MNAME (primary name server domain name)
//   - RNAME (responsible party email domain name)
//   - SERIAL (unsigned 32-bit version number)
//   - REFRESH (32-bit time interval before refresh)
//   - RETRY (32-bit time interval for retry)
//   - EXPIRE (32-bit upper limit on authoritative time)
//   - MINIMUM (minimum TTL to export with RRs from zone)
//
// ParseSOARecord parses a standalone SOA RDATA block. Compression pointers cannot be resolved in a
// standalone block; use the response parser for wire messages.
func ParseSOARecord(data []byte) (*SOARecord, error) {
	return parseSOARecordAt(data, 0, len(data))
}

// parseSOARecordAt parses SOA RDATA at offset in a full DNS message, bounded by end. Domain names may
// use message compression, so pointers resolve against data rather than the RDATA slice.
func parseSOARecordAt(data []byte, offset, end int) (*SOARecord, error) {
	if offset < 0 || end < offset || end > len(data) || offset+22 > end {
		return nil, ErrTooShort
	}

	mname := ParseDomainName(data, offset)
	if !mname.OK || mname.Next > end {
		return nil, ErrInvalidName
	}

	rname := ParseDomainName(data, mname.Next)
	if !rname.OK || rname.Next > end {
		return nil, ErrInvalidName
	}

	pos := rname.Next
	if pos+20 > end {
		return nil, ErrTooShort
	}

	return &SOARecord{
		MNAME:   mname.Name,
		RNAME:   rname.Name,
		Serial:  binary.BigEndian.Uint32(data[pos : pos+4]),
		Refresh: binary.BigEndian.Uint32(data[pos+4 : pos+8]),
		Retry:   binary.BigEndian.Uint32(data[pos+8 : pos+12]),
		Expire:  binary.BigEndian.Uint32(data[pos+12 : pos+16]),
		Minimum: binary.BigEndian.Uint32(data[pos+16 : pos+20]),
	}, nil
}

// ExtractSOAFromNXDOMAIN extracts the first SOA record from the authority section of an NXDOMAIN
// response and captures its RR TTL. RFC 2308 Section 5 takes the negative-cache TTL from
// min(SOA RR TTL, SOA.MINIMUM), so the TTL must travel with the record; the SOA is not required to
// be the first authority RR (an NS or RRSIG may precede it).
func ExtractSOAFromNXDOMAIN(data []byte) (*SOARecord, error) {
	if len(data) < 12 {
		return nil, ErrTooShort
	}

	offset := 12
	qdcount := int(binary.BigEndian.Uint16(data[4:6]))
	ancount := int(binary.BigEndian.Uint16(data[6:8]))
	nscount := int(binary.BigEndian.Uint16(data[8:10]))

	// Skip question section.
	for range qdcount {
		next, ok := skipQuestionEntry(data, offset)
		if !ok {
			return nil, ErrTooShort
		}

		offset = next
	}

	// Skip answer section.
	for range ancount {
		next, ok := skipResourceRecord(data, offset)
		if !ok {
			return nil, ErrTooShort
		}

		offset = next
	}

	if nscount == 0 {
		return nil, errors.New("no authority records in NXDOMAIN response (RFC 1035)")
	}

	// The SOA may follow other authority records (NS, RRSIG), so scan the whole section.
	for range nscount {
		typeOffset := SkipDomainName(data, offset)
		if typeOffset+10 > len(data) {
			return nil, ErrTooShort
		}

		rrType := binary.BigEndian.Uint16(data[typeOffset : typeOffset+2])
		ttl := parseTTL(binary.BigEndian.Uint32(data[typeOffset+4 : typeOffset+8]))
		rdlength := int(binary.BigEndian.Uint16(data[typeOffset+8 : typeOffset+10]))

		rdataStart := typeOffset + 10
		rrEnd := rdataStart + rdlength
		if rrEnd > len(data) {
			return nil, ErrTooShort
		}

		if rrType == TypeSOA {
			soa, err := parseSOARecordAt(data, rdataStart, rrEnd)
			if err != nil {
				return nil, err
			}

			soa.TTL = ttl

			return soa, nil
		}

		offset = rrEnd
	}

	return nil, errors.New("no SOA record in the NXDOMAIN authority section")
}

// skipResourceRecord returns the offset just past one resource record, or false when the record does
// not fit in data.
func skipResourceRecord(data []byte, offset int) (int, bool) {
	typeOffset := SkipDomainName(data, offset)
	if typeOffset+10 > len(data) {
		return typeOffset, false
	}

	rdlength := int(binary.BigEndian.Uint16(data[typeOffset+8 : typeOffset+10]))

	rrEnd := typeOffset + 10 + rdlength
	if rrEnd > len(data) {
		return rrEnd, false
	}

	return rrEnd, true
}
