package doqresolver

import (
	"errors"
	"testing"

	"sawkins/internal/resolver"
)

// TestParseDNSResponse_Truncated covers the reopened F-22: a stream transport (DoQ) must never use a
// response with the TC bit set; it cannot retry over TCP, so it must return ErrTruncated.
func TestParseDNSResponse_Truncated(t *testing.T) {
	t.Parallel()

	packet := []byte{0x00, 0x01, 0x82, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

	if _, err := parseDNSResponse(packet); !errors.Is(err, resolver.ErrTruncated) {
		t.Fatalf("parseDNSResponse() error = %v, want resolver.ErrTruncated", err)
	}
}
