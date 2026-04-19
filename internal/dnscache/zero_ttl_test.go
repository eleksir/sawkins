package dnscache

import (
	"errors"
	"net"
	"testing"
	"time"
)

func newZeroTTLTestCache(t *testing.T) *Cache {
	t.Helper()

	c := New(Config{
		Shards:    1,
		MaxLen:    10,
		MinTTL:    time.Second,
		MaxTTL:    time.Minute,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	return c
}

func TestSet_ZeroTTLIsNotCached(t *testing.T) {
	t.Parallel()

	c := newZeroTTLTestCache(t)
	c.Set("zero.example", []net.IP{net.ParseIP("192.0.2.1")}, 0)

	if _, err := c.Get("zero.example"); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("Get() error = %v, want ErrCacheMiss", err)
	}

	if got := c.Len(); got != 0 {
		t.Fatalf("Len() = %d, want 0", got)
	}
}

func TestSetNegative_ZeroTTLIsNotCached(t *testing.T) {
	t.Parallel()

	c := newZeroTTLTestCache(t)
	c.SetNegative("negative.example", true, false, 0)

	if _, err := c.Get("negative.example"); !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("Get() error = %v, want ErrCacheMiss", err)
	}
}
