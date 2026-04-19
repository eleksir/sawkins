package dnswire

import (
	"errors"
	"fmt"
)

type (
	// RCError represents an RFC-defined DNS response error per RFC 1035 Section 8.
	RCError struct {
		Msg      string
		Code     uint8
		FullCode uint16
		Extended bool
	}
)

// Standard response codes from RFC 1035 Section 8.
const (
	RcodeNoerror  uint8 = 0 // NOERR - no error condition.
	RcodeFormerr  uint8 = 1 // Server cannot decode query section.
	RcodeServfail uint8 = 2 // Server unable to complete operation.
	RcodeNxdomain uint8 = 3 // Name does not exist.
	RcodeNotimp   uint8 = 4 // Opcode or EEV not implemented.
	RcodeRefused  uint8 = 5 // Server refuses query.
)

// Error interface implementation for RCError.
func (e *RCError) Error() string {
	switch e.Code {
	case RcodeFormerr:
		return "FORMATERR: server cannot decode query section (RFC 1035 Section 8)"
	case RcodeServfail:
		return "SERVFAIL: server unable to complete operation (RFC 1035 + RFC 2376)"
	case RcodeNxdomain:
		return "NXDOMAIN: domain name does not exist (RFC 1035 Section 4.1.1)"
	case RcodeNotimp:
		return "NOTIMP: opcode is not implemented (RFC 1035 Section 8 + RFC 6891)"
	case RcodeRefused:
		return "REFUSED: server refuses to perform operation (RFC 1035 Section 8 + RFC 2672)"
	default:
		if e.Extended {
			return fmt.Sprintf("Extended RCODE error (0x%04X): %s", e.FullCode, e.Msg)
		}

		return fmt.Sprintf("Unknown response code RCODE=%d: %s", e.Code, e.Msg)
	}
}

// GetRCODENAME returns the RFC name for a given RCODE value.
func GetRCODENAME(code uint8) string {
	switch code {
	case 0:
		return "NOERR"
	case 1:
		return "FORMATERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("UNKNOWN_RCODE_0x%02X", code)
	}
}

// RCErrorString returns a formatted string for the given RCError.
func RCErrorString(e *RCError) string {
	if e.Extended {
		return fmt.Sprintf("Extended RCODE 0x%04X", e.FullCode)
	}

	switch e.Code {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMATERR - server cannot decode query (RFC 1035 Section 8)"
	case 2:
		return "SERVFAIL - server unable to complete operation (RFC 1035 + RFC 2376)"
	case 3:
		return "NXDOMAIN - domain does not exist (RFC 1035 Section 4.1.1 format extended validation Appendix A)"
	case 4:
		return "NOTIMP - opcode not implemented (RFC 6891 Section 2.3)"
	case 5:
		return "REFUSED - server refuses query (RFC 2672 + RFC 4037 extended codes Appendix A)"
	default:
		return fmt.Sprintf("UNKNOWN_RCODE_0x%02X", e.Code)
	}
}

// IsRCError checks if the given error is a DNS RCODE error.
func IsRCError(err error) bool {
	if err == nil {
		return false
	}

	var rfcErr *RCError

	return errors.As(err, &rfcErr)
}
