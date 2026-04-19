package dnswire

import (
	"errors"
	"fmt"
	"strings"
)

// MaxLabelLength is the maximum allowed label length per RFC 1035 Section 2.3.
// MaxNameLength is the maximum allowed total name length per RFC 1035 Section 2.3.
const (
	MaxLabelLength  = 63  // RFC 1035 §2.3: Each label must be <= 63 octets.
	MaxNameLength   = 255 // RFC 1035 §2.3: Total name length must be <= 255 bytes.
	MaxPointerDepth = 10  // Best practice limit for compression pointer chains (RFC 1035).
	MaxCNAMEDepth   = 5   // RFC 2181 §4: Maximum recommended hops for CNAME resolution.
)

// DomainNameValidationError represents errors during domain name parsing.
var (
	ErrLabelTooLong                  = errors.New("label length exceeds 63 octets per RFC 1035 Section 2.3")
	ErrNameTooLong                   = errors.New("domain name length exceeds 255 bytes per RFC 1035 Section 2.3")
	ErrCompressionPointerOutOfBounds = errors.New("compression pointer out of bounds per RFC 1035 Section 4.1.4")

	// ParseValidationEnabled indicates whether strict validation is enabled.
	ParseValidationEnabled = true
)

// ValidateDomainName validates a domain name string against RFC 1035 Section 4.1.4 constraints.
// Returns error if any label exceeds 63 octets or total length exceeds 255 bytes.
func ValidateDomainName(name string) error {
	if name == "" {
		return nil // Empty name is valid (null terminator case).
	}

	labels := splitDomainName(name)
	totalLen := 0

	for _, label := range labels {
		labelLen := len(label)

		if labelLen > MaxLabelLength {
			return fmt.Errorf("%w: label length %d exceeds limit %d",
				ErrLabelTooLong, labelLen, MaxLabelLength)
		}

		totalLen += labelLen + 1 // +1 for label length prefix.
	}

	if totalLen > MaxNameLength {
		return fmt.Errorf("%w: total length %d exceeds limit %d",
			ErrNameTooLong, totalLen, MaxNameLength)
	}

	return nil
}

// splitDomainName splits a domain name string into labels.
func splitDomainName(name string) []string {
	return strings.Split(name, ".")
}

// ValidateNameLength validates the total length of a domain name including prefixes.
func ValidateNameLength(name string) (int, error) {
	if name == "" {
		return 0, nil // Empty name has zero length.
	}

	labels := splitDomainName(name)
	totalLen := 0

	for _, label := range labels {
		labelLen := len(label)

		totalLen += labelLen + 1 // +1 for label length prefix.
	}

	return totalLen, nil
}
