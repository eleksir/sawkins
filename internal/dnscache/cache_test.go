//go:build !arc_eviction

package dnscache

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

var testIPs = []net.IP{
	net.ParseIP("192.0.2.1"),
	net.ParseIP("192.0.2.2"),
	net.ParseIP("2001:db8::1"),
}

func TestNew(t *testing.T) {
	c := New(Config{
		Shards: 4,
		MaxLen: 100,
		MinTTL: 1 * time.Second,
		MaxTTL: 10 * time.Second,
	})

	if c == nil {
		t.Fatal("New returned nil")
	}

	if c.Len() != 0 {
		t.Errorf("expected empty cache, got %d entries", c.Len())
	}

	c.Close()
}

func TestSetAndGet(t *testing.T) {
	c := New(Config{
		Shards:    4,
		MaxLen:    100,
		MinTTL:    1 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})

	host := "example.com"

	c.Set(host, testIPs, 5*time.Second)

	got, err := c.Get(host)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if len(got) != len(testIPs) {
		t.Errorf("expected %d IPs, got %d", len(testIPs), len(got))
	}

	c.Close()
}

func TestCacheMiss(t *testing.T) {
	c := New(Config{
		Shards: 4,
		MaxLen: 100,
		MinTTL: 1 * time.Second,
		MaxTTL: 10 * time.Second,
	})

	_, err := c.Get("nonexistent.example.com")
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected ErrCacheMiss, got %v", err)
	}

	c.Close()
}

func TestExpiration(t *testing.T) {
	c := New(Config{
		Shards:    1,
		MaxLen:    10,
		MinTTL:    50 * time.Millisecond,
		MaxTTL:    100 * time.Millisecond,
		NoCleanup: true,
	})

	host := "expiretest.com"

	c.Set(host, testIPs, 50*time.Millisecond)

	time.Sleep(60 * time.Millisecond)

	_, err := c.Get(host)
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected cache miss after expiration, got %v", err)
	}

	c.Close()
}

func TestSetNegative(t *testing.T) {
	c := New(Config{
		Shards:    4,
		MaxLen:    100,
		MinTTL:    1 * time.Second,
		MaxTTL:    10 * time.Second,
		NegTTL:    10 * time.Second,
		NoCleanup: true,
	})

	host := "nxdomain.example.com"
	c.SetNegative(host, true, false, 5*time.Second)

	_, err := c.Get(host)
	if !errors.Is(err, ErrNxDomain) {
		t.Errorf("expected ErrNxDomain, got %v", err)
	}

	host = "servfail.example.com"
	c.SetNegative(host, false, true, 5*time.Second)

	_, err = c.Get(host)
	if !errors.Is(err, ErrServFail) {
		t.Errorf("expected ErrServFail, got %v", err)
	}

	c.Close()
}

func TestTTLClamping(t *testing.T) {
	c := New(Config{
		Shards:    2,
		MaxLen:    10,
		MinTTL:    5 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})

	// Test MinTTL clamping
	ttl := c.clampTTL(1*time.Second, 5*time.Second, 10*time.Second)
	if ttl != 5*time.Second {
		t.Errorf("expected MinTTL 5s, got %v", ttl)
	}

	// Test MaxTTL clamping
	ttl = c.clampTTL(100*time.Second, 5*time.Second, 10*time.Second)
	if ttl != 10*time.Second {
		t.Errorf("expected MaxTTL 10s, got %v", ttl)
	}

	// Test in-range
	ttl = c.clampTTL(7*time.Second, 5*time.Second, 10*time.Second)
	if ttl != 7*time.Second {
		t.Errorf("expected 7s, got %v", ttl)
	}

	c.Close()
}

func TestCaseInsensitive(t *testing.T) {
	c := New(Config{
		Shards:    2,
		MaxLen:    10,
		MinTTL:    5 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})

	c.Set("example.com", testIPs, 5*time.Second)

	got, err := c.Get("EXAMPLE.COM")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if len(got) == 0 {
		t.Error("expected addresses, got none")
	}

	c.Close()
}

func TestSharding(t *testing.T) {
	c := New(Config{
		Shards:    16,
		MaxLen:    1000,
		MinTTL:    1 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})

	// Same hostname overwrites - should only be 1
	for i := 0; i < 100; i++ {
		host := fmt.Sprintf("host%d.example.com", i)
		c.Set(host, testIPs, 5*time.Second)
	}

	if c.Len() != 100 {
		t.Errorf("expected 100 entries, got %d", c.Len())
	}

	c.Close()
}

func TestMultipleHosts(t *testing.T) {
	c := New(Config{
		Shards:    16,
		MaxLen:    1000,
		MinTTL:    1 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})

	// Test unique hostnames
	for i := 0; i < 100; i++ {
		host := fmt.Sprintf("host%d.example.com", i)
		c.Set(host, testIPs, 5*time.Second)
	}

	if c.Len() != 100 {
		t.Errorf("expected 100 entries, got %d", c.Len())
	}

	c.Close()
}

func TestStats(t *testing.T) {
	c := New(Config{
		Shards:    2,
		MaxLen:    100,
		MinTTL:    1 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})

	c.Get("miss.example.com")
	c.Set("hit.example.com", testIPs, 5*time.Second)
	c.Get("hit.example.com")

	stats := c.Stats()

	if stats.Hits != 1 {
		t.Errorf("expected 1 hit, got %d", stats.Hits)
	}

	if stats.Misses != 1 {
		t.Errorf("expected 1 miss, got %d", stats.Misses)
	}

	if stats.Writes != 1 {
		t.Errorf("expected 1 write, got %d", stats.Writes)
	}

	c.Close()
}

func TestExpiredEntry_ReturnsCacheMiss(t *testing.T) {
	t.Log("Get on expired entry returns ErrCacheMiss (not stale data)")

	c := New(Config{
		Shards:    1,
		MaxLen:    10,
		MinTTL:    10 * time.Millisecond,
		MaxTTL:    50 * time.Millisecond,
		NoCleanup: true,
	})
	defer c.Close()

	c.Set("example.com", testIPs, 10*time.Millisecond)

	// Immediately should be a hit.
	_, err := c.Get("example.com")
	if err != nil {
		t.Fatalf("expected hit before expiry, got: %v", err)
	}

	// Wait for expiry.
	time.Sleep(60 * time.Millisecond)

	_, err = c.Get("example.com")
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected ErrCacheMiss after expiry, got %v", err)
	}
}

func TestExpiredEntry_StillInMapAfterExpiry(t *testing.T) {
	t.Log("Expired entry remains in the map but returns cache miss (no cleanup without trigger)")

	c := New(Config{
		Shards:    1,
		MaxLen:    100,
		MinTTL:    10 * time.Millisecond,
		MaxTTL:    50 * time.Millisecond,
		NoCleanup: true,
	})
	defer c.Close()

	c.Set("example.com", testIPs, 10*time.Millisecond)

	// Wait for expiry.
	time.Sleep(60 * time.Millisecond)

	// Get returns miss.
	_, err := c.Get("example.com")
	if !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("expected miss, got %v", err)
	}

	// But the entry is still tracked (Len counts it).
	if c.Len() != 1 {
		t.Errorf("expected 1 entry in len (expired but not cleaned), got %d", c.Len())
	}
}

func TestCleanupOnSet_RemovesExpiredEntries(t *testing.T) {
	t.Log("Set triggers cleanupShard when shard is full, removing expired entries")

	c := New(Config{
		Shards:    1,
		MaxLen:    5,
		MinTTL:    50 * time.Millisecond,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})
	defer c.Close()

	// Fill shard to capacity with 5 entries.
	c.Set("keep0.com", testIPs, 10*time.Second)
	c.Set("keep1.com", testIPs, 10*time.Second)
	c.Set("keep2.com", testIPs, 10*time.Second)
	c.Set("keep3.com", testIPs, 10*time.Second)
	c.Set("expireme.com", testIPs, 50*time.Millisecond)

	// Wait for expireme to expire.
	time.Sleep(100 * time.Millisecond)

	if c.Len() != 5 {
		t.Fatalf("expected 5 entries (1 expired but not cleaned), got %d", c.Len())
	}

	// expireme returns miss (logically expired but still in map).
	_, err := c.Get("expireme.com")
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected miss for expired entry, got %v", err)
	}

	// Adding a new entry triggers cleanup (shard at capacity).
	c.Set("trigger.com", testIPs, 10*time.Second)

	// expireme should be removed, trigger added → 5 entries.
	if c.Len() != 5 {
		t.Errorf("expected 5 entries after cleanup, got %d", c.Len())
	}

	// Expired entry now gone.
	_, err = c.Get("expireme.com")
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected miss for cleaned entry, got %v", err)
	}

	// New entry is a hit.
	_, err = c.Get("trigger.com")
	if err != nil {
		t.Errorf("expected hit for new entry, got %v", err)
	}
}

func TestMultipleTTLs_ExpireIndependently(t *testing.T) {
	t.Log("Entries with different TTLs expire independently")

	c := New(Config{
		Shards:    1,
		MaxLen:    100,
		MinTTL:    10 * time.Millisecond,
		MaxTTL:    200 * time.Millisecond,
		NoCleanup: true,
	})
	defer c.Close()

	// Entry with very short TTL.
	c.Set("short.com", testIPs, 10*time.Millisecond)

	// Entry with longer TTL.
	c.Set("long.com", testIPs, 200*time.Millisecond)

	// Wait for short to expire but not long.
	time.Sleep(60 * time.Millisecond)

	// Short should be expired.
	_, err := c.Get("short.com")
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected miss for short TTL entry, got %v", err)
	}

	// Long should still be valid.
	_, err = c.Get("long.com")
	if err != nil {
		t.Errorf("expected hit for long TTL entry, got %v", err)
	}
}

func TestNegativeEntry_ExpiresCorrectly(t *testing.T) {
	t.Log("Negative cache entries expire after NegTTL")

	c := New(Config{
		Shards:    1,
		MaxLen:    100,
		MinTTL:    10 * time.Millisecond,
		MaxTTL:    200 * time.Millisecond,
		NegTTL:    50 * time.Millisecond,
		NoCleanup: true,
	})
	defer c.Close()

	// Set a negative entry with 50ms TTL.
	c.SetNegative("nxdomain.test", true, false, 50*time.Millisecond)

	// Immediately should be a negative hit.
	_, err := c.Get("nxdomain.test")
	if !errors.Is(err, ErrNxDomain) {
		t.Fatalf("expected ErrNxDomain before expiry, got %v", err)
	}

	// Wait for expiry.
	time.Sleep(100 * time.Millisecond)

	// Should now be a cache miss.
	_, err = c.Get("nxdomain.test")
	if !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected cache miss after negative entry expiry, got %v", err)
	}
}

func TestOverwrite_ResetsExpiry(t *testing.T) {
	t.Log("Overwriting a cache entry resets the expiry timer")

	c := New(Config{
		Shards:    1,
		MaxLen:    100,
		MinTTL:    100 * time.Millisecond,
		MaxTTL:    500 * time.Millisecond,
		NoCleanup: true,
	})
	defer c.Close()

	// Set with short TTL.
	c.Set("example.com", testIPs, 100*time.Millisecond)

	// Immediately overwrite with longer TTL.
	c.Set("example.com", testIPs, 500*time.Millisecond)

	// Wait past the original TTL.
	time.Sleep(200 * time.Millisecond)

	// Should still be valid (reset by the overwrite).
	_, err := c.Get("example.com")
	if err != nil {
		t.Errorf("expected hit after overwrite-reset TTL, got %v", err)
	}
}

func TestConcurrent(t *testing.T) {
	c := New(Config{
		Shards: 16,
		MaxLen: 1000,
		MinTTL: 1 * time.Second,
		MaxTTL: 10 * time.Second,
	})

	done := make(chan bool)

	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				host := "concurrent.example.com"
				c.Set(host, testIPs, 5*time.Second)
				c.Get(host)
			}
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		<-done
	}

	if c.Len() == 0 {
		t.Error("expected entries after concurrent access")
	}

	c.Close()
}

func TestBoundedEviction_EvictsOldestWhenFull(t *testing.T) {
	c := New(Config{
		Shards:    1,
		MaxLen:    3,
		MinTTL:    1 * time.Second,
		MaxTTL:    10 * time.Second,
		NoCleanup: true,
	})
	defer c.Close()

	c.Set("oldest.com", testIPs, 10*time.Second)
	c.Set("middle.com", testIPs, 10*time.Second)
	c.Set("newest.com", testIPs, 10*time.Second)

	if c.Len() != 3 {
		t.Fatalf("expected 3 entries, got %d", c.Len())
	}

	// Every existing entry is still valid; the write path must evict the oldest to stay bounded.
	c.Set("fourth.com", testIPs, 10*time.Second)

	if c.Len() != 3 {
		t.Fatalf("expected bounded cache to hold 3 entries, got %d", c.Len())
	}

	if _, err := c.Get("oldest.com"); !errors.Is(err, ErrCacheMiss) {
		t.Errorf("expected oldest entry to be evicted, got %v", err)
	}

	if _, err := c.Get("fourth.com"); err != nil {
		t.Errorf("expected fourth entry to be present, got %v", err)
	}
}
