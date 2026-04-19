package dnsclient

import (
	"testing"
	"time"
)

// TestNewSystemAdapter_PlumbsTimeout covers F-65: resolve_timeout must reach the system stage like it
// reaches the other four transports.
func TestNewSystemAdapter_PlumbsTimeout(t *testing.T) {
	t.Parallel()

	adapter, err := newSystemAdapter("ip", 7*time.Second)
	if err != nil {
		t.Fatalf("newSystemAdapter() error = %v", err)
	}

	if got := adapter.r.Timeout(); got != 7*time.Second {
		t.Fatalf("system resolver timeout = %v, want 7s", got)
	}
}
