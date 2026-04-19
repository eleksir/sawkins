package dnsclient

import (
	"runtime"
	"testing"
	"time"
)

// TestNew_FailureClosesCache reproduces F-139: New built the cache (cleanup goroutine + ticker)
// before the resolver chain, and a chain error returned without closing it, leaking a goroutine per
// failed construction (every bad SIGHUP reload).
func TestNew_FailureClosesCache(t *testing.T) {
	cfg := Config{
		ResolverOrder: []string{"doh"},
		Timeout:       time.Second,
		MaxRetries:    1,
	}

	// One warm-up call settles the runtime before the baseline is taken.
	if _, err := New(cfg); err == nil {
		t.Fatal("New() with no DoH server = nil error, want a construction error")
	}

	baseline := runtime.NumGoroutine()

	for range 10 {
		if _, err := New(cfg); err == nil {
			t.Fatal("New() with no DoH server = nil error, want a construction error")
		}
	}

	if got := runtime.NumGoroutine(); got > baseline+1 {
		t.Fatalf("goroutines = %d, want <= %d after 10 failed New calls", got, baseline+1)
	}
}
