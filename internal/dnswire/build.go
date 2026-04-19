// Package dnswire implements DNS message wire-format encoding and decoding per RFC 1035.
package dnswire

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"strings"
	"time"
)

// Question represents a DNS question section entry per RFC 1035 Section 4.1.2.
type (
	Question struct {
		Name   string
		QType  uint16
		QClass uint16
	}

	// RR represents a DNS resource record per RFC 1035 Section 4.1.3.
	RR struct {
		Name   string
		RData  []byte
		TTL    uint32
		RType  uint16
		RClass uint16
	}
)

// Class constants for DNS queries per RFC 1035 Section 3.2.4
// and Flag constants for DNS message headers per RFC 1035 Section 4.1.1.
const (
	ClassIN uint16 = 1 // Internet class.

	FlagQR uint16 = 0x8000 // Query/response flag (1=response).
	FlagRD uint16 = 0x0100 // Recursion desired.
	FlagAA uint16 = 0x0400 // Authoritative answer.
	FlagTC uint16 = 0x0200 // Truncated response.

	// FixedQueryID is the transaction ID connection-oriented transports use:
	// RFC 9250 Section 4.2.1 mandates 0 for DoQ and RFC 8484 Section 4.1 recommends it for DoH.
	FixedQueryID uint16 = 0

	// PaddingBlockSize is the fixed block size used for DoQ query padding (RFC 9250 Section 5.4).
	PaddingBlockSize = 128

	// maxPreallocatedPacket caps the BuildPacket capacity hint. A DNS message is bounded by the
	// 16-bit TCP length prefix; larger inputs still build, they just grow the buffer.
	maxPreallocatedPacket = 1 << 16
)

// BuildName encodes a domain name into DNS wire format.
//
// It returns nil when a label is empty or longer than RFC 1035 allows, or when the encoded name
// would exceed the 255-octet total limit.
func BuildName(name string) []byte {
	length, ok := wireNameLength(name)
	if !ok {
		return nil
	}

	return appendWireName(make([]byte, 0, length), name)
}

// wireNameLength validates name and returns its encoded length, so callers can size the message
// before emitting it. It returns false under the same conditions BuildName returns nil.
func wireNameLength(name string) (int, bool) {
	if name == "." || name == "" {
		return 1, true
	}

	name = strings.TrimSuffix(name, ".")

	total := 1 // Root terminator.
	start := 0

	for i := range len(name) {
		if name[i] != '.' {
			continue
		}

		labelLen := i - start
		if labelLen == 0 || labelLen > MaxLabelLength {
			return 0, false
		}

		total += 1 + labelLen

		start = i + 1
	}

	labelLen := len(name) - start
	if labelLen == 0 || labelLen > MaxLabelLength {
		return 0, false
	}

	total += 1 + labelLen
	if total > MaxNameLength {
		return 0, false
	}

	return total, true
}

// appendWireName appends the encoding of a name that wireNameLength has already validated.
func appendWireName(dst []byte, name string) []byte {
	if name == "." || name == "" {
		return append(dst, 0x00)
	}

	name = strings.TrimSuffix(name, ".")

	start := 0

	for i := range len(name) {
		if name[i] != '.' {
			continue
		}

		label := name[start:i]

		dst = append(dst, byte(len(label)&0xFF))
		dst = append(dst, label...)

		start = i + 1
	}

	label := name[start:]

	dst = append(dst, byte(len(label)&0xFF))
	dst = append(dst, label...)

	return append(dst, 0x00)
}

// BuildPacket constructs a DNS message for testing purposes.
//
// It returns nil when a section holds more records than its 16-bit count can express.
func BuildPacket(id uint16, flags uint16, questions []Question, answers []RR) []byte {
	if len(questions) > math.MaxUint16 || len(answers) > math.MaxUint16 {
		return nil
	}

	// Size exactly first so the message is written into one buffer. Validation also lives here, so
	// an unencodable name fails before any bytes are emitted.
	size := 12

	for _, q := range questions {
		nameLen, ok := wireNameLength(q.Name)
		if !ok {
			return nil
		}

		size += nameLen + 4
	}

	for _, rr := range answers {
		if len(rr.RData) > math.MaxUint16 {
			return nil
		}

		nameLen, ok := wireNameLength(rr.Name)
		if !ok {
			return nil
		}

		size += nameLen + 10 + len(rr.RData)
	}

	capacity := size
	if capacity < 12 || capacity > maxPreallocatedPacket {
		capacity = maxPreallocatedPacket
	}

	buf := make([]byte, 0, capacity)

	buf = binary.BigEndian.AppendUint16(buf, id)
	buf = binary.BigEndian.AppendUint16(buf, flags)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(questions)&0xFFFF))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(answers)&0xFFFF))
	buf = binary.BigEndian.AppendUint16(buf, 0) // NSCOUNT.
	buf = binary.BigEndian.AppendUint16(buf, 0) // ARCOUNT.

	for _, q := range questions {
		buf = appendWireName(buf, q.Name)
		buf = binary.BigEndian.AppendUint16(buf, q.QType)
		buf = binary.BigEndian.AppendUint16(buf, q.QClass)
	}

	for _, rr := range answers {
		buf = appendWireName(buf, rr.Name)
		buf = binary.BigEndian.AppendUint16(buf, rr.RType)
		buf = binary.BigEndian.AppendUint16(buf, rr.RClass)
		buf = binary.BigEndian.AppendUint32(buf, rr.TTL)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rr.RData)&0xFFFF))
		buf = append(buf, rr.RData...)
	}

	return buf
}

// RandomID returns a cryptographically random 16-bit transaction ID per RFC 1035 Section 4.1.1.
// Uses crypto/rand with time-based fallback per RFC 5452 Section 9 recommendations.
func RandomID() uint16 {
	var buf [2]byte

	if _, err := rand.Read(buf[:]); err != nil {
		return uint16(time.Now().UnixNano() & 0xFFFF)
	}

	return binary.BigEndian.Uint16(buf[:])
}

// BuildQuery creates a DNS query packet for the given hostname and record type.
// Returns the query bytes with a random transaction ID per RFC 1035 Section 4.1.1.
func BuildQuery(name string, qtype uint16) []byte {
	return BuildQueryWithID(name, qtype, RandomID())
}

// BuildQueryWithID creates a DNS query packet carrying the caller-supplied transaction ID.
// Stream-oriented transports match responses by stream rather than by ID, so they pin the ID
// instead of randomizing it per query.
func BuildQueryWithID(name string, qtype uint16, id uint16) []byte {
	question := Question{
		Name:   name,
		QType:  qtype,
		QClass: ClassIN,
	}

	return BuildPacket(id, FlagRD, []Question{question}, nil)
}

// BuildQueryWithPadding builds a query whose total length is a multiple of blockSize. It adds an
// EDNS(0) Padding option (RFC 7830) as required by RFC 9250 Section 5.4. A blockSize <= 0 returns
// the unpadded query.
func BuildQueryWithPadding(name string, qtype uint16, id uint16, blockSize int) []byte {
	query := BuildQueryWithID(name, qtype, id)
	if query == nil {
		return nil
	}

	if blockSize <= 0 {
		return query
	}

	// OPT RR: NAME(1) + TYPE(2) + CLASS(2) + TTL(4) + RDLEN(2) + option header(4) + padding.
	const (
		optFixed            = 15
		maxPaddingBlockSize = 512
	)

	if blockSize > maxPaddingBlockSize {
		blockSize = maxPaddingBlockSize
	}

	padding := (blockSize - (len(query)+optFixed)%blockSize) % blockSize
	if padding < 0 || padding > math.MaxUint16 {
		padding = 0
	}

	opt := OPTRecord{
		UDPSize: 4096,
		Options: []OPTOption{{
			Code:   OptionPadding,
			Length: uint16(padding),
			Data:   make([]byte, padding),
		}},
	}

	query = append(query, opt.Encode()...)
	binary.BigEndian.PutUint16(query[10:12], 1) // ARCOUNT.

	return query
}

// QueryID returns a random 16-bit transaction ID per RFC 1035 Section 4.1.1.
func QueryID() uint16 {
	return RandomID()
}
