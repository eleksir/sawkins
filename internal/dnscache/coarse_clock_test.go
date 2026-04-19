package dnscache

import (
	"testing"
	"time"
)

// TestNew_InitializesCoarseClock checks that a cache with the refresh worker starts with a snapshot.
func TestNew_InitializesCoarseClock(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards: 1,
		MaxLen: 4,
		MinTTL: time.Minute,
		MaxTTL: time.Hour,
		NegTTL: time.Minute,
	})
	t.Cleanup(func() { _ = c.Close() })

	if c.coarse.Load() == nil {
		t.Fatal("coarse clock snapshot is nil after New with a cleanup worker")
	}
}

// TestCacheIsLive exercises both branches: the unsafe-to-trust margin falls back to time.Now, and a
// future expiry is live regardless of the snapshot source.
func TestCacheIsLive(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards:    1,
		MaxLen:    4,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	if c.coarse.Load() != nil {
		t.Fatal("NoCleanup cache unexpectedly has a coarse snapshot")
	}

	if !c.isLive(time.Now().Add(time.Hour)) {
		t.Fatal("future record reported dead without a snapshot")
	}

	if c.isLive(time.Now().Add(-time.Hour)) {
		t.Fatal("past record reported live without a snapshot")
	}

	snapshot := time.Now()
	c.coarse.Store(&snapshot)

	if !c.isLive(snapshot.Add(time.Hour)) {
		t.Fatal("future record reported dead with a snapshot")
	}

	if c.isLive(time.Now().Add(-time.Hour)) {
		t.Fatal("past record reported live with a recent snapshot")
	}

	// Inside the margin the snapshot is not trusted; the exact clock must still decide correctly.
	if !c.isLive(snapshot.Add(coarseClockMargin / 2)) {
		t.Fatal("record inside the margin reported dead while still valid")
	}

	if c.isLive(snapshot.Add(-coarseClockMargin / 2)) {
		t.Fatal("record inside the margin reported live after it expired")
	}
}

// TestClose_DropsCoarseClock ensures a closed cache never consults a frozen snapshot.
func TestClose_DropsCoarseClock(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards: 1,
		MaxLen: 4,
		MinTTL: time.Minute,
		MaxTTL: time.Hour,
		NegTTL: time.Minute,
	})

	if c.coarse.Load() == nil {
		t.Fatal("coarse clock snapshot is nil before Close")
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}

	if c.coarse.Load() != nil {
		t.Fatal("coarse clock snapshot survived Close")
	}
}
