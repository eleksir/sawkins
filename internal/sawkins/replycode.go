package sawkins

import (
	"errors"
	"net"
	"syscall"
)

// replyCodeForDialError maps an outbound dial failure to the RFC 1928 Section 6 REP value that
// describes it. The RFC defines no timeout code, so a timeout is reported as host unreachable
// rather than as a generic server failure.
func replyCodeForDialError(err error) uint8 {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ReplyConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return ReplyNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return ReplyHostUnreachable
	}

	var netErr net.Error

	if errors.As(err, &netErr) && netErr.Timeout() {
		return ReplyHostUnreachable
	}

	return ReplyGeneralFailure
}
