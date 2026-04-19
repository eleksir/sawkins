package dnswire

const (
	// maxInlinePointerTargets bounds the allocation-free loop-detection set. Real names follow one or
	// two pointers; a longer chain falls back to a map so the exact-offset rule still applies.
	maxInlinePointerTargets = 8
)

type (
	// DomainName is the decoded result of a domain name at one message offset.
	DomainName struct {
		// Name is the decoded name; the root name decodes to "".
		Name string
		// Next is the offset just past the encoded name.
		Next int
		// OK reports whether decoding succeeded.
		OK bool
	}

	// nameParser holds the decoded text and the visited pointer targets for one ParseDomainName call.
	// It stays on the caller's stack, so decoding allocates only the result string.
	nameParser struct {
		seen         map[int]bool
		pointers     [maxInlinePointerTargets]int
		length       int
		pointerCount int
		keepText     bool
		buf          [MaxNameLength]byte
	}
)

// ParseDomainName parses a domain name from DNS wire format with strict validation.
// Per RFC 1035 Section 4.1.4 and 6.2, handles:
//   - Label length prefix for each label.
//   - Compression pointers (high bit set).
//   - Null terminator.
//
// Validation per RFC 1035 Section 2.3:
//   - Each label must be <= 63 octets.
//   - Total name length must be <= 255 bytes.
func ParseDomainName(data []byte, offset int) DomainName {
	var parser nameParser

	parser.keepText = true

	next, ok := parser.parse(data, offset, 0)

	return DomainName{Name: string(parser.buf[:parser.length]), Next: next, OK: ok}
}

// validateDomainName applies the same name rules as ParseDomainName but discards the text. Section
// walkers use it when they only need the next offset, so parsing a message does not allocate for
// every name it merely steps over.
func validateDomainName(data []byte, offset int) (int, bool) {
	var parser nameParser

	return parser.parse(data, offset, 0)
}

// parse walks the label and pointer chain iteratively, appending labels to the parser buffer as it
// goes. It reproduces the recursive Next rule: the offset past the first pointer followed, else the
// offset past the root terminator on success or the failure site on error.
func (p *nameParser) parse(data []byte, offset, wireLen int) (int, bool) {
	pointerNext := -1

	for {
		if offset >= len(data) {
			return p.fail(offset, pointerNext), false
		}

		// Check for null terminator first. The root label adds one octet.
		if data[offset] == 0 {
			if wireLen+1 > MaxNameLength {
				return p.fail(offset, pointerNext), false
			}

			if pointerNext >= 0 {
				return pointerNext, true
			}

			return offset + 1, true
		}

		// Check for compression pointer.
		if data[offset]&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return p.fail(offset, pointerNext), false
			}

			pointer := int(data[offset]&0x3F)<<8 | int(data[offset+1])

			// Validate pointer is within bounds.
			if pointer >= len(data) {
				return p.fail(offset, pointerNext), false
			}

			// Detect compression loop per RFC 1035 Section 6.2.
			if !p.visit(pointer) {
				return p.fail(offset, pointerNext), false
			}

			if pointerNext < 0 {
				pointerNext = offset + 2
			}

			offset = pointer

			continue
		}

		// Regular label: check length byte.
		length := int(data[offset])

		// Validate label length per RFC 1035 Section 2.3.
		if length > MaxLabelLength {
			return p.fail(offset, pointerNext), false
		}

		// Enforce the total name length limit: each label costs one length octet plus its bytes and
		// the root terminator costs one more.
		wireLen += 1 + length
		if wireLen >= MaxNameLength {
			return p.fail(offset, pointerNext), false
		}

		offset += 1 + length

		if offset > len(data) {
			return p.fail(offset, pointerNext), false
		}

		if p.keepText {
			p.appendLabel(data[offset-length : offset])
		}
	}
}

// fail picks the offset reported on a decode failure, matching the recursive shape: an enclosing
// pointer's continuation wins over the deeper failure site.
func (p *nameParser) fail(offset, pointerNext int) int {
	if pointerNext >= 0 {
		return pointerNext
	}

	return offset
}

// visit records a compression-pointer target and reports false when it repeats, which is the loop
// RFC 1035 Section 4.1.4 chains must not contain.
func (p *nameParser) visit(pointer int) bool {
	if p.seen != nil {
		if p.seen[pointer] {
			return false
		}

		p.seen[pointer] = true

		return true
	}

	for i := range p.pointerCount {
		if p.pointers[i] == pointer {
			return false
		}
	}

	if p.pointerCount < len(p.pointers) {
		p.pointers[p.pointerCount] = pointer
		p.pointerCount++

		return true
	}

	p.seen = make(map[int]bool, len(p.pointers)+1)
	for i := range p.pointerCount {
		p.seen[p.pointers[i]] = true
	}

	p.seen[pointer] = true

	return true
}

// appendLabel appends one dot-separated label to the accumulated name. The wire length limit bounds
// the whole name below MaxNameLength octets, so the buffer always has room.
func (p *nameParser) appendLabel(label []byte) {
	if p.length > 0 {
		p.buf[p.length] = '.'
		p.length++
	}

	p.length += copy(p.buf[p.length:], label)
}

// SkipDomainName skips a domain name in DNS wire format.
// Handles compression pointers at every label boundary per RFC 1035 Section 4.1.4.
// Returns the offset after the domain name (including null terminator or pointer).
func SkipDomainName(data []byte, offset int) int {
	for offset < len(data) {
		b := data[offset]

		if b == 0 {
			return offset + 1
		}

		if b&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return offset
			}

			return offset + 2
		}

		labelLen := int(b)
		offset++

		if labelLen > MaxLabelLength || offset+labelLen > len(data) {
			return offset
		}

		offset += labelLen
	}

	return offset
}

// SkipQuestionSection skips a DNS question section entry (name + QTYPE + QCLASS).
func SkipQuestionSection(data []byte, offset int) int {
	offset = SkipDomainName(data, offset)

	if offset+4 <= len(data) {
		offset += 4
	}

	return offset
}
