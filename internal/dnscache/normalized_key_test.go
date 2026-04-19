package dnscache

import (
	"errors"
	"net"
	"testing"
	"time"
)

// TestNormalizedKeyApi pins the contract of the normalized variants: they store under the exact key
// and remain visible through the case-insensitive public methods.
func TestNormalizedKeyApi(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards:    2,
		MaxLen:    16,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	ip := net.ParseIP("192.0.2.1")

	c.SetNormalized("positive.example", []net.IP{ip}, time.Minute)

	if _, err := c.GetNormalized("positive.example"); err != nil {
		t.Fatalf("GetNormalized(positive) = %v, want hit", err)
	}

	if _, err := c.Get("POSITIVE.EXAMPLE"); err != nil {
		t.Fatalf("Get(POSITIVE) = %v, want hit through the case-insensitive wrapper", err)
	}

	c.SetNegativeNormalized("nxdomain.example", true, false, time.Minute)

	if _, err := c.Get("NXDOMAIN.EXAMPLE"); !errors.Is(err, ErrNxDomain) {
		t.Fatalf("Get(NXDOMAIN) = %v, want ErrNxDomain", err)
	}

	c.SetNegativeNormalized("servfail.example", false, true, time.Minute)

	if _, err := c.Get("SERVFAIL.EXAMPLE"); !errors.Is(err, ErrServFail) {
		t.Fatalf("Get(SERVFAIL) = %v, want ErrServFail", err)
	}

	c.SetNoDataNormalized("nodata.example", time.Minute)

	if _, err := c.Get("NODATA.EXAMPLE"); !errors.Is(err, ErrNoData) {
		t.Fatalf("Get(NODATA) = %v, want ErrNoData", err)
	}
}

// TestNormalizedKey_ZeroTTLIsNotStored keeps the fast-path early return for non-positive TTLs.
func TestNormalizedKey_ZeroTTLIsNotStored(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards:    1,
		MaxLen:    8,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	c.SetNormalized("zero.example", []net.IP{net.ParseIP("192.0.2.1")}, 0)
	c.SetNegativeNormalized("negative.example", true, false, 0)
	c.SetNoDataNormalized("nodata.example", 0)

	if got := c.Len(); got != 0 {
		t.Fatalf("Len() = %d, want 0", got)
	}
}
