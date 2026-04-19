package dnswire

import (
	"encoding/binary"
	"errors"
	"strconv"
)

type (
	// CAARecord represents a CAA (Certification Authority Authorization) record per RFC 8659 Section 4.
	CAARecord struct {
		Tag   string
		Value string
		Flags uint8
	}

	// HTTPSRRRecord represents an HTTPS Service Binding record per RFC 9460 Section 3.
	HTTPSRRRecord struct {
		Target    string
		SvcParams []byte
		Priority  uint16
	}
)

// SvcParamKey values that carry a defined length or structure, per RFC 9460 Section 14.3.
const (
	SvcParamKeyMandatory      uint16 = 0
	SvcParamKeyALPN           uint16 = 1
	SvcParamKeyNoDefaultALPN  uint16 = 2
	SvcParamKeyPort           uint16 = 3
	SvcParamKeyIPv4Hint       uint16 = 4
	SvcParamKeyECH            uint16 = 5
	SvcParamKeyIPv6Hint       uint16 = 6
	SvcParamKeyDoHPath        uint16 = 7
	svcParamKeyMandatoryFirst uint16 = 1
)

// ErrInvalidCAA is returned when CAA record parsing fails.
// ErrInvalidHTTPS is returned when HTTPS record parsing fails.
// ErrMalformedSvcParams is returned when SVCB/HTTPS SvcParams violate RFC 9460 Section 2.2.
var (
	ErrInvalidCAA         = errors.New("invalid CAA record")
	ErrInvalidHTTPS       = errors.New("invalid HTTPS record")
	ErrMalformedSvcParams = errors.New("malformed SvcParams")
)

// ParseCAARecord parses a CAA record from DNS response data.
// Per RFC 8659 Section 4.1, CAA RDATA contains:
//   - FLAGS (1 byte)
//   - TAG (length-prefixed string, max 15 bytes)
//   - VALUE (remaining bytes)
func ParseCAARecord(data []byte, offset int) (*CAARecord, int, error) {
	if offset+2 > len(data) {
		return nil, offset, ErrInvalidCAA
	}

	flags := data[offset]

	offset++

	tagLen := int(data[offset])

	offset++

	if tagLen < 1 || tagLen > 15 {
		return nil, offset, ErrInvalidCAA
	}

	if offset+tagLen > len(data) {
		return nil, offset, ErrInvalidCAA
	}

	tag := string(data[offset : offset+tagLen])

	// RFC 8659 Section 4.1: Tag is a sequence of ASCII alphanumerics; tag matching is
	// case-insensitive, so no normalization is needed here.
	if !isASCIIAlnum(tag) {
		return nil, offset, ErrInvalidCAA
	}

	offset += tagLen

	value := string(data[offset:])

	offset = len(data)

	return &CAARecord{
		Flags: flags,
		Tag:   tag,
		Value: value,
	}, offset, nil
}

// IsCritical checks if the CAA flag indicates a critical property.
func (c *CAARecord) IsCritical() bool {
	return c.Flags&0x80 != 0
}

// isASCIIAlnum reports whether s is a non-empty run of ASCII letters and digits (RFC 8659 4.1).
func isASCIIAlnum(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}

		return false
	}

	return true
}

// ParseHTTPSRecord parses an HTTPS record from DNS response data.
// Per RFC 9460 Section 2, HTTPS RDATA contains:
//   - SvcPriority (2 bytes)
//   - TargetName (uncompressed domain name)
//   - SvcParams (key/length/value triples)
//
// RFC 9460 Section 2.2 makes the whole RR malformed when TargetName is compressed, when SvcParams
// are not in strictly increasing key order, when a value length overruns the RDATA, or when a keyed
// value violates its length rule. ErrMalformedSvcParams reports all of those so the caller can reject
// the entire RRset. AliasMode SvcParams are accepted and ignored (RFC 9460 Section 2.4.2).
func ParseHTTPSRecord(data []byte, offset int) (*HTTPSRRRecord, int, error) {
	if offset+2 > len(data) {
		return nil, offset, ErrInvalidHTTPS
	}

	priority := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	if offset >= len(data) {
		return nil, offset, ErrInvalidHTTPS
	}

	// Name compression is forbidden in TargetName (RFC 9460 Section 2.2).
	if !validateUncompressedName(data, offset) {
		return nil, offset, ErrMalformedSvcParams
	}

	owner := ParseDomainName(data, offset)
	if !owner.OK {
		return nil, offset, ErrInvalidHTTPS
	}

	offset = owner.Next

	svcParams := make([]byte, len(data)-offset)
	copy(svcParams, data[offset:])

	if priority == 0 {
		// RFC 9460 Section 2.4.2: SvcParams in AliasMode are ignored.
		svcParams = nil
	} else if err := validateSvcParams(svcParams); err != nil {
		return nil, offset, err
	}

	return &HTTPSRRRecord{
		Priority:  priority,
		Target:    owner.Name,
		SvcParams: svcParams,
	}, len(data), nil
}

// validateUncompressedName reports whether the wire-format name at offset uses no compression
// pointers. RFC 9460 Section 2.2 requires an uncompressed TargetName.
func validateUncompressedName(data []byte, offset int) bool {
	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			return true
		}

		if length&0xC0 != 0 {
			return false
		}

		offset += 1 + length
	}

	return false
}

// validateSvcParams enforces the RFC 9460 Section 2.2 well-formedness rules on a SvcParams list.
func validateSvcParams(svcParams []byte) error {
	var (
		prevKey uint16
		first   = true
	)

	for offset := 0; offset < len(svcParams); {
		if offset+4 > len(svcParams) {
			return ErrMalformedSvcParams
		}

		key := binary.BigEndian.Uint16(svcParams[offset : offset+2])
		valueLen := int(binary.BigEndian.Uint16(svcParams[offset+2 : offset+4]))

		offset += 4

		if offset+valueLen > len(svcParams) {
			return ErrMalformedSvcParams
		}

		value := svcParams[offset : offset+valueLen]

		offset += valueLen

		if !first && key <= prevKey {
			return ErrMalformedSvcParams
		}

		first = false
		prevKey = key

		if !validSvcParamValue(key, value) {
			return ErrMalformedSvcParams
		}
	}

	return nil
}

// validSvcParamValue applies the per-key length rule from RFC 9460 Section 14.3.
// Unknown keys are opaque and therefore always well formed.
func validSvcParamValue(key uint16, value []byte) bool {
	switch key {
	case SvcParamKeyMandatory:
		return validMandatoryList(value)

	case SvcParamKeyALPN:
		return validALPNIDs(value)

	case SvcParamKeyNoDefaultALPN:
		return len(value) == 0

	case SvcParamKeyPort:
		return len(value) == 2

	case SvcParamKeyIPv4Hint:
		return len(value) >= 4 && len(value)%4 == 0

	case SvcParamKeyIPv6Hint:
		return len(value) >= 16 && len(value)%16 == 0

	default:
		return true
	}
}

// validMandatoryList checks that the mandatory key list is even-sized, strictly increasing, and
// free of key 0 (RFC 9460 Section 2.2).
func validMandatoryList(value []byte) bool {
	if len(value) < 2 || len(value)%2 != 0 {
		return false
	}

	var prevKey uint16

	for i := 0; i < len(value); i += 2 {
		key := binary.BigEndian.Uint16(value[i : i+2])

		if key < svcParamKeyMandatoryFirst {
			return false
		}

		if i > 0 && key <= prevKey {
			return false
		}

		prevKey = key
	}

	return true
}

// validALPNIDs checks the length-prefixed ALPN identifier list (RFC 9460 Section 7.1 / RFC 9460
// Section 14.3.1); empty identifiers are not allowed.
func validALPNIDs(value []byte) bool {
	if len(value) == 0 {
		return false
	}

	for offset := 0; offset < len(value); {
		idLen := int(value[offset])
		offset++

		if idLen == 0 || offset+idLen > len(value) {
			return false
		}

		offset += idLen
	}

	return true
}

// String returns a human-readable representation of the CAA record.
func (c *CAARecord) String() string {
	result := "CAA: flags=" + strconv.FormatUint(uint64(c.Flags), 10) + ", tag=" + c.Tag + ", value=" + c.Value
	if c.IsCritical() {
		result = "CAA: CRITICAL, tag=" + c.Tag + ", value=" + c.Value
	}

	return result
}

// String returns a human-readable representation of the HTTPS record.
func (h *HTTPSRRRecord) String() string {
	return "HTTPS: priority=" + strconv.FormatUint(uint64(h.Priority), 10) + ", target=" + h.Target
}
