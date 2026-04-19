package dnscache

import (
	"testing"
	"time"
)

func TestSetNegative_HonorsSOATTL(t *testing.T) {
	t.Parallel()

	c := New(Config{
		Shards:    1,
		MaxLen:    10,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	before := time.Now()
	c.SetNegative("short.example", true, false, 10*time.Second)

	shard := c.shard("short.example")
	shard.mu.RLock()
	rec := shard.cache["short.example"]
	shard.mu.RUnlock()

	if rec == nil {
		t.Fatal("negative record was not stored")
	}

	// The positive-record MinTTL (1 minute) must not extend a 10s SOA-derived negative TTL.
	if rec.ExpiresAt.After(before.Add(11 * time.Second)) {
		t.Fatalf("negative TTL was floored: expires in %v", rec.ExpiresAt.Sub(before))
	}
}
