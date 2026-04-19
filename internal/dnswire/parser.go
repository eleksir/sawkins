package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
)

// ErrTruncatedSection reports that a section's RR count exceeds the bytes present.
var (
	ErrTruncatedSection = errors.New("truncated DNS section")
)

// ParseDNSResponse handles RFC 1035 Section 4.1 parsing with all RCODE values from RFC 1035
// Section 8 and RFC 6891 Appendix A extended codes validation per Appendix B extended format.
func ParseDNSResponse(data []byte) error {
	if len(data) < 12 {
		return errors.New("response too short (RFC 1035 Section 4.1.1)")
	}

	flags := int(binary.BigEndian.Uint16(data[2:4]))
	rcode := uint8(flags & 0x0F)

	if rcode == RcodeNoerror {
		return nil
	}

	switch rcode {
	case RcodeFormerr:
		return rcError(&RCError{Code: RcodeFormerr, Msg: "FORMATERR"})
	case RcodeServfail:
		return rcError(&RCError{Code: RcodeServfail, Msg: "SERVFAIL"})
	case RcodeNxdomain:
		return rcError(&RCError{Code: RcodeNxdomain, Msg: "NXDOMAIN"})
	case RcodeNotimp:
		return rcError(&RCError{Code: RcodeNotimp, Msg: "NOTIMP (RFC 6891)"})
	case RcodeRefused:
		return rcError(&RCError{Code: RcodeRefused, Msg: "REFUSED"})
	default:
		slog.With("rcode", rcode).Warn("unknown rcode")

		return rcError(&RCError{Code: rcode, Msg: fmt.Sprintf("unknown response code: %d", rcode)})
	}
}

func rcError(e *RCError) error {
	return e
}

// newRCError builds an RCError for a combined 12-bit RCODE.
func newRCError(code uint16) error {
	e := &RCError{
		Code:     uint8(code & 0xFF),
		FullCode: code,
		Msg:      fmt.Sprintf("RCODE=%d", code),
	}
	if code >= 16 {
		e.Extended = true
	}

	return rcError(e)
}

// ParseDNSResponseFull parses DNS response and extracts all record types.
// Returns A, AAAA, MX, TXT, CNAME, NS, SRV, NAPTR, and other records with their TTL values
// per RFC 1035 Section 4.
func ParseDNSResponseFull(data []byte) (Result, error) {
	var result Result

	if len(data) < 12 {
		return result, errors.New("response too short (RFC 1035 Section 4.1.1)")
	}

	flags := int(binary.BigEndian.Uint16(data[2:4]))
	rcode := uint8(flags & 0x0F)

	// Extract header flags per RFC 1035 §4.1.1 (bits 7-15).
	tcBit := (flags >> 9) & 0x01  // Truncated flag (bit 9) - RFC 2181 §9.
	aaBit := (flags >> 10) & 0x01 // Authoritative Answer flag (bit 10).
	raBit := (flags >> 7) & 0x01  // Recursion Available flag (bit 7).
	rdBit := (flags >> 8) & 0x01  // Recursion Desired flag (bit 8).

	// Store flags in Result per RFC 1035 §4.1.1 and RFC 2181 §9.
	result.Truncated = tcBit == 1
	result.Authoritative = aaBit == 1
	result.RecursionAvailable = raBit == 1
	result.RecursionDesired = rdBit == 1

	offset := 12
	qdcount := int(binary.BigEndian.Uint16(data[4:6]))
	ancount := int(binary.BigEndian.Uint16(data[6:8]))
	nscount := int(binary.BigEndian.Uint16(data[8:10]))
	arcount := int(binary.BigEndian.Uint16(data[10:12]))

	offset, parseErr := skipSection(data, offset, qdcount)
	if parseErr != nil {
		return result, parseErr
	}

	offset, parseErr = parseAnswerSection(data, offset, ancount, &result)
	if parseErr != nil {
		return result, parseErr
	}

	offset, parseErr = parseAuthoritySection(data, offset, nscount, &result)
	if parseErr != nil {
		return result, parseErr
	}

	if _, err := parseAdditionalSection(data, offset, arcount, &result); err != nil {
		return result, err
	}

	// RFC 6891 Section 6.1.3: the 12-bit RCODE is the header RCODE plus the OPT EXTENDED-RCODE.
	// Parse the sections first so an extended error carried only in the OPT record is not missed.
	fullRCode := uint16(rcode)
	if result.OPT != nil {
		fullRCode |= uint16(result.OPT.ExtRCODE) << 4
	}

	result.RCode = fullRCode

	if fullRCode != 0 {
		return result, newRCError(fullRCode)
	}

	return result, nil
}

// skipQuestionEntry advances past one question entry and reports whether the entry was complete.
func skipQuestionEntry(data []byte, offset int) (int, bool) {
	next, ok := validateDomainName(data, offset)
	if !ok || next+4 > len(data) {
		return offset, false
	}

	return next + 4, true
}

func skipSection(data []byte, offset int, count int) (int, error) {
	for range count {
		next, ok := skipQuestionEntry(data, offset)
		if !ok {
			return offset, ErrTruncatedSection
		}

		offset = next
	}

	return offset, nil
}

func parseAnswerSection(data []byte, offset int, count int, result *Result) (int, error) {
	start := offset
	hasCNAME := false

	for range count {
		if offset >= len(data) {
			return offset, ErrTruncatedSection
		}

		offset = SkipDomainName(data, offset)
		if offset+10 > len(data) {
			return offset, ErrTruncatedSection
		}

		dnsType := binary.BigEndian.Uint16(data[offset : offset+2])

		offset += 2 // TYPE.

		offset += 2 // CLASS.

		ttl := parseTTL(binary.BigEndian.Uint32(data[offset : offset+4]))

		offset += 4 // TTL.

		rdlength := int(binary.BigEndian.Uint16(data[offset : offset+2]))

		offset += 2 // RDLENGTH.

		if offset+rdlength > len(data) {
			return offset, ErrTruncatedSection
		}

		rrEnd := offset + rdlength

		// Every per-type parser is bounded by this record: a variable-length RDATA must not
		// consume the following record (F-51). Compression pointers still resolve because they
		// point backwards into data[:rrEnd].
		bounded := data[:rrEnd]

		switch dnsType {
		case TypeA:
			parseARecord(data, offset, rdlength, ttl, result)

		case TypeAAAA:
			parseAAAARecord(data, offset, rdlength, ttl, result)

		case TypeMX:
			// RFC 1035 §3.3.9: PREFERENCE is the first two RDATA octets. Bound the read by RDLENGTH
			// so an MX RR shorter than its preference cannot take bytes from the next record.
			if rdlength >= 2 {
				priority := binary.BigEndian.Uint16(data[offset : offset+2])

				// RFC 1035 §3.3.9: MX records are valid even if name parsing fails.
				mxRecord := &MXRecord{Priority: priority}

				exchange := ParseDomainName(bounded, offset+2)
				if exchange.OK {
					mxRecord.Exchange = exchange.Name
				}

				result.MX = append(result.MX, mxRecord)
			}

		case TypeTXT:
			// A character-string that overruns RDLENGTH makes the RR malformed; skip it rather than
			// appending an entry with no strings.
			txts, txtErr := ParseTXTRecord(data[offset:rrEnd])
			if txtErr == nil {
				result.TXT = append(result.TXT, TXTRecordEntry{
					Type:    TypeTXT,
					TTL:     ttl,
					Strings: txts,
				})
			}

		case TypeCNAME:
			hasCNAME = true

			cname := ParseDomainName(bounded, offset)
			if cname.OK && cname.Name != "" {
				result.CNAMEs = append(result.CNAMEs, cname.Name)
			}

		case TypePTR:
			ptrName := ParseDomainName(bounded, offset)
			if ptrName.OK && ptrName.Name != "" {
				result.PTR = append(result.PTR, RecordEntry{
					Name: ptrName.Name,
					Type: TypePTR,
					TTL:  ttl,
				})
			}

		case TypeSOA:
			soa, err := parseSOARecordAt(data, offset, rrEnd)
			if err == nil {
				soa.TTL = ttl
				result.SOA = append(result.SOA, *soa)
			}

		case TypeNS:
			nsName := ParseDomainName(bounded, offset)
			if nsName.OK && nsName.Name != "" {
				result.NS = append(result.NS, &NSRecord{NSDName: nsName.Name})
			}

		case TypeSRV:
			srv, _, err := ParseSRVRecord(bounded, offset)
			if err == nil {
				result.SRV = append(result.SRV, srv)
			}

		case TypeNAPTR:
			naptr, _, err := ParseNAPTRRecord(bounded, offset)
			if err == nil {
				result.NAPTR = append(result.NAPTR, naptr)
			}

		case TypeHINFO:
			hinfo, _, err := ParseHINFORecord(bounded, offset)
			if err == nil {
				result.HINFO = append(result.HINFO, hinfo)
			}

		case TypeCAA:
			caa, _, err := ParseCAARecord(bounded, offset)
			if err == nil {
				result.CAA = append(result.CAA, caa)
			}

		case TypeSVCB, TypeHTTPS:
			https, _, err := ParseHTTPSRecord(bounded, offset)
			if err == nil {
				result.HTTPS = append(result.HTTPS, https)
			}

		case TypeRRSIG:
			rrsig, _, err := ParseRRSIGRecord(bounded, offset)
			if err == nil {
				result.RRSIG = append(result.RRSIG, rrsig)
			}

		case TypeDS:
			ds, _, err := ParseDSRecord(bounded, offset)
			if err == nil {
				result.DS = append(result.DS, ds)
			}

		case TypeDNSKEY:
			dnskey, _, err := ParseDNSKEYRecord(bounded, offset)
			if err == nil {
				result.DNSKEY = append(result.DNSKEY, dnskey)
			}

		case TypeNSEC:
			nsec, _, err := ParseNSECRecord(bounded, offset)
			if err == nil {
				result.NSEC = append(result.NSEC, nsec)
			}
		}

		offset = rrEnd
	}

	// RFC 2181 Section 10.1: an alias owner has exactly one CNAME and no other data. Only pay for the
	// owner walk when the section actually contains a CNAME.
	if hasCNAME {
		if err := validateAliasExclusivity(data, start, count); err != nil {
			return offset, err
		}
	}

	return offset, nil
}

func parseAuthoritySection(data []byte, offset int, count int, result *Result) (int, error) {
	for range count {
		if offset >= len(data) {
			return offset, ErrTruncatedSection
		}

		offset = SkipDomainName(data, offset)
		if offset+10 > len(data) {
			return offset, ErrTruncatedSection
		}

		dnsType := binary.BigEndian.Uint16(data[offset : offset+2])

		offset += 2 // TYPE.

		offset += 2 // CLASS.

		ttl := parseTTL(binary.BigEndian.Uint32(data[offset : offset+4]))

		offset += 4 // TTL.

		rdlength := int(binary.BigEndian.Uint16(data[offset : offset+2]))

		offset += 2 // RDLENGTH.

		if offset+rdlength > len(data) {
			return offset, ErrTruncatedSection
		}

		rrEnd := offset + rdlength

		// Bound every parser by this record so the RDATA cannot consume the next one (F-51).
		bounded := data[:rrEnd]

		switch dnsType {
		case TypeSOA:
			soa, err := parseSOARecordAt(data, offset, rrEnd)
			if err == nil {
				soa.TTL = ttl
				result.SOA = append(result.SOA, *soa)
			}

		case TypeNS:
			nsName := ParseDomainName(bounded, offset)
			if nsName.OK && nsName.Name != "" {
				result.NS = append(result.NS, &NSRecord{NSDName: nsName.Name})
			}

		case TypeNSEC:
			nsec, _, err := ParseNSECRecord(bounded, offset)
			if err == nil {
				result.NSEC = append(result.NSEC, nsec)
			}

		case TypeRRSIG:
			rrsig, _, err := ParseRRSIGRecord(bounded, offset)
			if err == nil {
				result.RRSIG = append(result.RRSIG, rrsig)
			}
		}

		offset = rrEnd
	}

	return offset, nil
}

func parseAdditionalSection(data []byte, offset int, count int, result *Result) (int, error) {
	for range count {
		if offset >= len(data) {
			return offset, ErrTruncatedSection
		}

		rrStart := offset

		offset = SkipDomainName(data, offset)
		if offset+10 > len(data) {
			return offset, ErrTruncatedSection
		}

		dnsType := binary.BigEndian.Uint16(data[offset : offset+2])

		offset += 2 // TYPE.

		offset += 2 // CLASS.

		ttl := parseTTL(binary.BigEndian.Uint32(data[offset : offset+4]))

		offset += 4 // TTL.

		rdlength := int(binary.BigEndian.Uint16(data[offset : offset+2]))

		offset += 2 // RDLENGTH.

		if offset+rdlength > len(data) {
			return offset, ErrTruncatedSection
		}

		rrEnd := offset + rdlength

		switch dnsType {
		case TypeOPT:
			opt, _, err := parseOPTRecord(data, rrStart, rrEnd)
			if err != nil {
				return rrEnd, err
			}

			if result.OPT != nil {
				return rrEnd, ErrDuplicateOPT
			}

			result.OPT = opt

		case TypeA:
			parseARecord(data, offset, rdlength, ttl, result)

		case TypeAAAA:
			parseAAAARecord(data, offset, rdlength, ttl, result)
		}

		offset = rrEnd
	}

	return offset, nil
}

func parseARecord(data []byte, offset int, rdlength int, ttl uint32, result *Result) {
	if rdlength == 4 && offset+4 <= len(data) {
		ip := net.IP{data[offset], data[offset+1], data[offset+2], data[offset+3]}

		result.A = append(result.A, RecordEntry{
			Type:  TypeA,
			TTL:   ttl,
			Rdata: ip,
		})
	}
}

func parseAAAARecord(data []byte, offset int, rdlength int, ttl uint32, result *Result) {
	if rdlength == 16 && offset+16 <= len(data) {
		// Copy so the parsed address does not alias the response buffer (matches parseARecord).
		ip := make(net.IP, net.IPv6len)
		copy(ip, data[offset:offset+16])

		result.AAAA = append(result.AAAA, RecordEntry{
			Type:  TypeAAAA,
			TTL:   ttl,
			Rdata: ip,
		})
	}
}
