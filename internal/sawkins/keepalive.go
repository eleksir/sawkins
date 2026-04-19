package sawkins

import (
	"time"
)

const (
	defaultKeepAliveInterval = 30 * time.Second
)

// keepAlivePeriod returns the TCP keepalive period for the configured value. An unset or non-positive
// value selects the documented 30 s default (F-77).
func keepAlivePeriod(seconds int) time.Duration {
	period := time.Duration(seconds) * time.Second
	if period <= 0 {
		period = defaultKeepAliveInterval
	}

	return period
}
