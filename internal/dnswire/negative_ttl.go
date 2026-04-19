package dnswire

import (
	"errors"
	"time"
)

// NegativeTTL returns the RFC 2308 Section 5 negative-cache TTL from the first SOA record in the
// authority section: the smaller of the SOA RR's TTL and SOA.MINIMUM. It returns 0 when the message
// cannot be parsed, has no SOA record, or the computed TTL is 0, which means the response must not be
// cached. A nonzero DNS RCODE is not a parse failure: the parser still returns the sections it read,
// so an NXDOMAIN response yields its SOA-derived TTL.
func NegativeTTL(data []byte) time.Duration {
	result, err := ParseDNSResponseFull(data)
	if err != nil {
		if _, ok := errors.AsType[*RCError](err); !ok {
			return 0
		}
	}

	return NegativeTTLFromResult(result)
}

// NegativeTTLFromResult returns the RFC 2308 Section 5 negative-cache TTL from the first SOA
// record in result: the smaller of the SOA RR's TTL and SOA.MINIMUM. It returns 0 when result has
// no SOA record or the computed TTL is 0. A caller that already parsed the response can reuse the
// parsed SOA instead of parsing the wire form a second time.
func NegativeTTLFromResult(result Result) time.Duration {
	if len(result.SOA) == 0 {
		return 0
	}

	soa := result.SOA[0]

	return time.Duration(min(soa.TTL, soa.Minimum)) * time.Second
}
