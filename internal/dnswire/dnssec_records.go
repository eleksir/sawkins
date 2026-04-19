package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

type (
	// RRSIGRecord represents a DNSSEC RRSIG record per RFC 4034 Section 3.1.
	RRSIGRecord struct {
		SignersName  string
		Signature    []byte
		OriginalTTL  uint32
		SignatureExp uint32
		SigInception uint32
		TypeCovered  uint16
		KeyTag       uint16
		Algorithm    uint8
		Labels       uint8
	}

	// DSRecord represents a DNSSEC DS (Delegation Signer) record per RFC 4034 Section 5.
	DSRecord struct {
		Digest     []byte
		KeyTag     uint16
		Algorithm  uint8
		DigestType uint8
	}

	// DNSKEYRecord represents a DNSSEC DNSKEY record per RFC 4034 Section 2.
	DNSKEYRecord struct {
		PublicKey []byte
		Flags     uint16
		Protocol  uint8
		Algorithm uint8
	}

	// NSECRecord represents a DNSSEC NSEC (Next Secure) record per RFC 4034 Section 4.
	NSECRecord struct {
		NextDomain string
		TypeBitmap []byte
	}
)

var (
	// ErrInvalidRRSIG is returned when RRSIG record parsing fails.
	ErrInvalidRRSIG = errors.New("invalid RRSIG record")
	// ErrInvalidDS is returned when DS record parsing fails.
	ErrInvalidDS = errors.New("invalid DS record")
	// ErrInvalidDNSKEY is returned when DNSKEY record parsing fails.
	ErrInvalidDNSKEY = errors.New("invalid DNSKEY record")
	// ErrInvalidNSEC is returned when NSEC record parsing fails.
	ErrInvalidNSEC = errors.New("invalid NSEC record")
)

// ParseRRSIGRecord parses an RRSIG record from DNS response data.
func ParseRRSIGRecord(data []byte, offset int) (*RRSIGRecord, int, error) {
	if offset+18 > len(data) {
		return nil, offset, ErrInvalidRRSIG
	}

	typeCovered := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	algorithm := data[offset]

	offset++

	labels := data[offset]

	offset++

	originalTTL := binary.BigEndian.Uint32(data[offset : offset+4])

	offset += 4

	sigExp := binary.BigEndian.Uint32(data[offset : offset+4])

	offset += 4

	sigInception := binary.BigEndian.Uint32(data[offset : offset+4])

	offset += 4

	keyTag := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	if !validateUncompressedName(data, offset) {
		return nil, offset, ErrInvalidRRSIG
	}

	signers := ParseDomainName(data, offset)
	if !signers.OK {
		return nil, offset, ErrInvalidRRSIG
	}

	offset = signers.Next

	remaining := len(data) - offset
	if remaining <= 0 {
		return nil, offset, ErrInvalidRRSIG
	}

	signature := make([]byte, remaining)
	copy(signature, data[offset:])

	offset += remaining

	return &RRSIGRecord{
		TypeCovered:  typeCovered,
		Algorithm:    algorithm,
		Labels:       labels,
		OriginalTTL:  originalTTL,
		SignatureExp: sigExp,
		SigInception: sigInception,
		KeyTag:       keyTag,
		SignersName:  signers.Name,
		Signature:    signature,
	}, offset, nil
}

// IsExpired checks if the RRSIG signature has expired.
func (r *RRSIGRecord) IsExpired() bool {
	return uint32(time.Now().Unix()&0xFFFFFFFF) > r.SignatureExp
}

// IsIncepted checks if the RRSIG signature has started being valid.
func (r *RRSIGRecord) IsIncepted() bool {
	return uint32(time.Now().Unix()&0xFFFFFFFF) >= r.SigInception
}

// ParseDSRecord parses a DS record from DNS response data.
func ParseDSRecord(data []byte, offset int) (*DSRecord, int, error) {
	if offset+4 > len(data) {
		return nil, offset, ErrInvalidDS
	}

	keyTag := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	algorithm := data[offset]

	offset++

	digestType := data[offset]

	offset++

	remaining := len(data) - offset
	if remaining <= 0 {
		return nil, offset, ErrInvalidDS
	}

	digest := make([]byte, remaining)
	copy(digest, data[offset:])

	offset += remaining

	return &DSRecord{
		KeyTag:     keyTag,
		Algorithm:  algorithm,
		DigestType: digestType,
		Digest:     digest,
	}, offset, nil
}

// ParseDNSKEYRecord parses a DNSKEY record from DNS response data.
func ParseDNSKEYRecord(data []byte, offset int) (*DNSKEYRecord, int, error) {
	if offset+4 > len(data) {
		return nil, offset, ErrInvalidDNSKEY
	}

	flags := binary.BigEndian.Uint16(data[offset : offset+2])

	offset += 2

	protocol := data[offset]

	offset++

	if protocol != 3 {
		return nil, offset, ErrInvalidDNSKEY
	}

	algorithm := data[offset]

	offset++

	remaining := len(data) - offset
	if remaining <= 0 {
		return nil, offset, ErrInvalidDNSKEY
	}

	publicKey := make([]byte, remaining)
	copy(publicKey, data[offset:])

	offset += remaining

	return &DNSKEYRecord{
		Flags:     flags,
		Protocol:  protocol,
		Algorithm: algorithm,
		PublicKey: publicKey,
	}, offset, nil
}

// IsZoneKey checks if the DNSKEY is a zone signing key.
func (d *DNSKEYRecord) IsZoneKey() bool {
	return d.Flags&0x100 != 0
}

// IsSEP checks if the DNSKEY is a secure entry point.
func (d *DNSKEYRecord) IsSEP() bool {
	return d.Flags&0x001 != 0
}

// ParseNSECRecord parses an NSEC record from DNS response data.
func ParseNSECRecord(data []byte, offset int) (*NSECRecord, int, error) {
	if !validateUncompressedName(data, offset) {
		return nil, offset, ErrInvalidNSEC
	}

	parsed := ParseDomainName(data, offset)
	if !parsed.OK {
		return nil, offset, ErrInvalidNSEC
	}

	offset = parsed.Next

	remaining := len(data) - offset
	if remaining <= 0 {
		return nil, offset, ErrInvalidNSEC
	}

	typeBitmap := make([]byte, remaining)
	copy(typeBitmap, data[offset:])

	if err := validateNSECBitmap(typeBitmap); err != nil {
		return nil, offset, err
	}

	offset += remaining

	return &NSECRecord{
		NextDomain: parsed.Name,
		TypeBitmap: typeBitmap,
	}, offset, nil
}

// validateNSECBitmap enforces the RFC 4034 Section 4.1.2 structure: blocks are window number,
// bitmap length (1..32), and bitmap; windows are strictly increasing; trailing zero octets are
// omitted.
func validateNSECBitmap(bitmap []byte) error {
	if len(bitmap) == 0 {
		return ErrInvalidNSEC
	}

	prevWindow := -1
	offset := 0

	for offset < len(bitmap) {
		if offset+2 > len(bitmap) {
			return ErrInvalidNSEC
		}

		window := int(bitmap[offset])
		length := int(bitmap[offset+1])

		offset += 2

		if length < 1 || length > 32 || offset+length > len(bitmap) {
			return ErrInvalidNSEC
		}

		if bitmap[offset+length-1] == 0 {
			return ErrInvalidNSEC
		}

		if window <= prevWindow {
			return ErrInvalidNSEC
		}

		prevWindow = window

		offset += length
	}

	return nil
}

// CoversType checks if the NSEC type bitmap covers the given type.
func (n *NSECRecord) CoversType(qtype uint16) bool {
	window := int(qtype / 256)
	typeInWindow := int(qtype % 256)

	offset := 0

	for offset+2 < len(n.TypeBitmap) {
		windowNum := int(n.TypeBitmap[offset])
		bitmapLen := int(n.TypeBitmap[offset+1])

		if windowNum == window && offset+2+bitmapLen <= len(n.TypeBitmap) {
			byteNum := typeInWindow / 8
			bitNum := typeInWindow % 8

			if byteNum < bitmapLen {
				byteVal := n.TypeBitmap[offset+2+byteNum]

				return (byteVal & (0x80 >> uint(bitNum))) != 0
			}
		}

		offset += 2 + bitmapLen
	}

	return false
}

// String returns a human-readable representation of the RRSIG record.
func (r *RRSIGRecord) String() string {
	return fmt.Sprintf("RRSIG: type=%d, alg=%d, labels=%d, keytag=%d, signer=%s",
		r.TypeCovered, r.Algorithm, r.Labels, r.KeyTag, r.SignersName)
}

// String returns a human-readable representation of the DS record.
func (d *DSRecord) String() string {
	return fmt.Sprintf("DS: keytag=%d, alg=%d, digesttype=%d",
		d.KeyTag, d.Algorithm, d.DigestType)
}

// String returns a human-readable representation of the DNSKEY record.
func (d *DNSKEYRecord) String() string {
	return fmt.Sprintf("DNSKEY: flags=%d, protocol=%d, alg=%d, pubkeylen=%d",
		d.Flags, d.Protocol, d.Algorithm, len(d.PublicKey))
}

// String returns a human-readable representation of the NSEC record.
func (n *NSECRecord) String() string {
	return "NSEC: next=" + n.NextDomain
}
