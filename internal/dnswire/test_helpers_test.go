package dnswire

import (
	"fmt"
)

// getRecordTypeName returns the name string for a record type.
func getRecordTypeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeMD:
		return "MD (OBSOLETE)"
	case TypeMF:
		return "MF (OBSOLETE)"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypeMB:
		return "MB (EXPERIMENTAL)"
	case TypeMG:
		return "MG (EXPERIMENTAL)"
	case TypeMR:
		return "MR (EXPERIMENTAL)"
	case TypeNULL:
		return "NULL (OBSOLETE)"
	case TypeWKS:
		return "WKS (OBSOLETE)"
	case TypePTR:
		return "PTR"
	case TypeHINFO:
		return "HINFO (OBSOLETE)"
	case TypeMINFO:
		return "MINFO (OBSOLETE)"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeOPT:
		return "OPT (EDNS0)"
	case TypeDS:
		return "DS"
	case TypeDNSKEY:
		return "DNSKEY"
	case TypeRRSIG:
		return "RRSIG"
	case TypeNSEC:
		return "NSEC"
	case TypeCAA:
		return "CAA"
	case TypeHTTPS:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// parseTXTStrings parses length-prefixed strings from TXT record RDATA (RFC 1035 §3.3.14).
func parseTXTStrings(data []byte) []string {
	var txts []string

	for i := 0; i < len(data); {
		if i >= len(data) {
			break
		}

		length := int(data[i])
		i++

		if length == 0 || i+length > len(data) {
			break
		}

		txts = append(txts, string(data[i:i+length]))
		i += length
	}

	return txts
}
