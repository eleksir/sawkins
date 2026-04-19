package resolver

import (
	"time"
)

const (
	// ServerSwitchBackoff is the delay before trying a different server address.
	ServerSwitchBackoff = 100 * time.Millisecond
	// ServerRepeatBackoff is the RFC 1035 Section 4.2.1 minimum retransmission interval when a
	// server address is repeated.
	ServerRepeatBackoff = 2 * time.Second
)

// RetryBackoff returns the delay before the next attempt: a short switch delay for a different
// server address, and the RFC 1035 Section 4.2.1 minimum for a repeated one.
func RetryBackoff(previous, next string) time.Duration {
	if previous == next {
		return ServerRepeatBackoff
	}

	return ServerSwitchBackoff
}
