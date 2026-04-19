package dnswire

import (
	"encoding/binary"
	"errors"
)

// ErrAliasExclusive reports an answer in which a CNAME owner also carries other data, or carries more
// than one CNAME. RFC 2181 Section 10.1 (R2181-003) allows only a single CNAME and, beside it, DNSSEC
// SIG/NXT/KEY records.
var (
	ErrAliasExclusive = errors.New("CNAME owner carries other data (RFC 2181 Section 10.1)")
)

// aliasOwnerState counts the records seen for one owner name during the alias check.
type (
	aliasOwnerState struct {
		cname int
		other int
	}
)

// validateAliasExclusivity walks one answer section and rejects an owner that has both a CNAME and any
// other data, or more than one CNAME. It is called only when the section contains a CNAME, so a plain
// A/AAAA answer pays nothing. The walk is order-independent: the conflict is detected whether the
// CNAME or the other record comes first.
func validateAliasExclusivity(data []byte, offset, count int) error {
	owners := make(map[string]*aliasOwnerState, 2)

	for range count {
		name := ParseDomainName(data, offset)
		if name.OK {
			offset = name.Next
		} else {
			offset = SkipDomainName(data, offset)
		}

		if offset+10 > len(data) {
			// The main parse already reported a truncated section.
			return nil
		}

		dnsType := binary.BigEndian.Uint16(data[offset : offset+2])
		rdlength := int(binary.BigEndian.Uint16(data[offset+8 : offset+10]))

		offset += 10 + rdlength
		if offset > len(data) {
			return nil
		}

		if !name.OK {
			continue
		}

		key := asciiLower(name.Name)

		state := owners[key]
		if state == nil {
			state = &aliasOwnerState{}
			owners[key] = state
		}

		switch dnsType {
		case TypeCNAME:
			state.cname++

			if state.cname > 1 || state.other > 0 {
				return ErrAliasExclusive
			}

		case TypeRRSIG, TypeNSEC, TypeDNSKEY:
			// DNSSEC records may accompany a CNAME (RFC 2181 Section 10.1).
		default:
			state.other++

			if state.cname > 0 {
				return ErrAliasExclusive
			}
		}
	}

	return nil
}

// asciiLower lowercases ASCII letters only. DNS label comparison is ASCII case-insensitive and every
// other octet must match exactly (RFC 1035 Section 2.3.3, R1035-018).
func asciiLower(s string) string {
	b := []byte(s)
	changed := false

	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
			changed = true
		}
	}

	if !changed {
		return s
	}

	return string(b)
}
