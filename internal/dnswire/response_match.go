package dnswire

import (
	"encoding/binary"
	"errors"
)

type (
	// questionFields is the QTYPE/QCLASS pair of the first question. The name is decoded separately so
	// validation compares it in place instead of materializing it as a string.
	questionFields struct {
		qType  uint16
		qClass uint16
	}
)

const (
	// headerLen is the fixed DNS header length per RFC 1035 Section 4.1.1.
	headerLen = 12
)

// ErrResponseMismatch reports that a DNS response does not belong to the query that was sent.
var (
	ErrResponseMismatch = errors.New("DNS response does not match the query")
)

// ValidateResponse checks that response belongs to query. It compares the 16-bit transaction ID,
// requires the QR bit to be set, and, when the response carries a question section, compares the
// first question's QNAME, QTYPE, and QCLASS. Names are compared case-insensitively per RFC 1035
// Section 2.3.3.
func ValidateResponse(query, response []byte) error {
	if len(query) < headerLen || len(response) < headerLen {
		return ErrResponseMismatch
	}

	if response[0] != query[0] || response[1] != query[1] {
		return ErrResponseMismatch
	}

	if binary.BigEndian.Uint16(response[2:4])&FlagQR == 0 {
		return ErrResponseMismatch
	}

	// RFC 7766 Section 7: when the response has a question section, its fields must match.
	if binary.BigEndian.Uint16(response[4:6]) == 0 {
		return nil
	}

	// The decoded names stay in these stack values, so a response costs no allocation per name.
	var queryParser, responseParser nameParser

	queryFields, ok := decodeFirstQuestion(query, &queryParser)
	if !ok {
		return ErrResponseMismatch
	}

	responseFields, ok := decodeFirstQuestion(response, &responseParser)
	if !ok {
		return ErrResponseMismatch
	}

	if !asciiEqualFoldBytes(queryParser.buf[:queryParser.length], responseParser.buf[:responseParser.length]) ||
		queryFields != responseFields {
		return ErrResponseMismatch
	}

	return nil
}

// decodeFirstQuestion decodes the first question of msg into parser and returns its type and class.
// The name is left in parser's buffer instead of being materialized as a string, which keeps normal
// response validation allocation-free on every transport.
func decodeFirstQuestion(msg []byte, parser *nameParser) (questionFields, bool) {
	parser.keepText = true

	next, ok := parser.parse(msg, headerLen, 0)
	if !ok || next+4 > len(msg) {
		return questionFields{}, false
	}

	return questionFields{
		qType:  binary.BigEndian.Uint16(msg[next : next+2]),
		qClass: binary.BigEndian.Uint16(msg[next+2 : next+4]),
	}, true
}

// asciiEqualFoldBytes reports whether a and b are equal ignoring ASCII letter case, per RFC 1035
// Section 2.3.3. Non-ASCII octets must match exactly; a Unicode case fold is unsuitable because it
// folds non-ASCII letters and treats distinct invalid UTF-8 bytes as equal.
func asciiEqualFoldBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}

	return true
}

// lowerASCII returns c folded to lower case when it is an ASCII upper-case letter.
func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}

	return c
}
