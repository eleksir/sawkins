package dnswire

import (
	"errors"
)

type (
	// RecordEntry represents a DNS resource record entry.
	RecordEntry struct {
		Rdata any
		Name  string
		TTL   uint32
		Type  uint16
	}

	// SOARecord represents an SOA (Start of Authority) record per RFC 1035 Section 5.1.
	SOARecord struct {
		MNAME   string
		RNAME   string
		Serial  uint32
		Refresh uint32
		Retry   uint32
		Expire  uint32
		Minimum uint32
		TTL     uint32
	}

	// Result holds parsed DNS response records.
	Result struct {
		OPT                *OPTRecord
		SRV                []*SRVRecord
		HINFO              []*HINFORecord
		TXT                []TXTRecordEntry
		CNAMEs             []string
		PTR                []RecordEntry
		SOA                []SOARecord
		NS                 []*NSRecord
		A                  []RecordEntry
		MX                 []*MXRecord
		CAA                []*CAARecord
		NAPTR              []*NAPTRRecord
		HTTPS              []*HTTPSRRRecord
		RRSIG              []*RRSIGRecord
		DS                 []*DSRecord
		DNSKEY             []*DNSKEYRecord
		NSEC               []*NSECRecord
		AAAA               []RecordEntry
		RCode              uint16 // Combined 12-bit response code: header RCODE plus OPT EXTENDED-RCODE.
		Truncated          bool   // TC flag - truncated response (RFC 2181 §9).
		Authoritative      bool   // AA flag - authoritative answer (RFC 1035 §4.1.1).
		RecursionAvailable bool   // RA flag - recursion available.
		RecursionDesired   bool   // RD flag - recursion desired.
	}

	// TXTRecordEntry represents a TXT record with parsed strings.
	TXTRecordEntry struct {
		Name    string
		Strings []string
		TTL     uint32
		Type    uint16
	}
)

// Common errors for DNS wire format Parsing.
var (
	ErrTooShort        = errors.New("response too short per RFC 1035 Section 4.1 minimum requirements")
	ErrInvalidName     = errors.New("invalid domain name per RFC 1035 Section 4.1.4")
	ErrCompressionLoop = errors.New("compression pointer loop detected per RFC 1035 Section 6.2")
)
