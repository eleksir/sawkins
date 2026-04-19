package dnscache

import (
	"testing"
	"time"
)

// TestCleanupShard_KeepsCapacityForIncomingWrite pins the write-path allocation contract: after a
// bounded cleanup leaves room for one incoming record, the index must keep enough spare capacity to
// accept it without regrowing. Before the in-place rewrite, cleanupShard sliced the evicted prefix
// away, dropping the spare capacity and forcing Set to reallocate the whole index every write.
func TestCleanupShard_KeepsCapacityForIncomingWrite(t *testing.T) {
	t.Parallel()

	const maxLen = 8

	c := New(Config{
		Shards:    1,
		MaxLen:    maxLen,
		MinTTL:    time.Minute,
		MaxTTL:    time.Hour,
		NegTTL:    time.Minute,
		NoCleanup: true,
	})
	t.Cleanup(func() { _ = c.Close() })

	shard := &c.shards[0]

	shard.mu.Lock()

	shard.index = make([]string, 0, maxLen)

	for i := range maxLen {
		host := "keep-" + string(rune('a'+i)) + ".example"
		shard.index = append(shard.index, host)
		shard.cache[host] = &dnsRecord{ExpiresAt: time.Now().Add(time.Hour)}
	}

	shard.mu.Unlock()

	c.cleanupShard(shard, maxLen-1)

	if got := len(shard.index); got != maxLen-1 {
		t.Fatalf("len(index) = %d, want %d", got, maxLen-1)
	}

	if got := cap(shard.index); got < maxLen {
		t.Fatalf("cap(index) = %d, want at least %d (append must not regrow)", got, maxLen)
	}
}

// TestCleanupShard_InPlacePreservesOrderAndMap checks that the in-place compaction keeps the
// surviving insertion order, drops expired and unknown hosts, and evicts the oldest survivors first.
func TestCleanupShard_InPlacePreservesOrderAndMap(t *testing.T) {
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

	now := time.Now()
	shard := &c.shards[0]

	shard.mu.Lock()

	shard.index = []string{"oldest", "expired", "ghost", "middle", "newest"}
	shard.cache = map[string]*dnsRecord{
		"oldest":  {ExpiresAt: now.Add(time.Hour)},
		"expired": {ExpiresAt: now.Add(-time.Second)},
		"middle":  {ExpiresAt: now.Add(time.Hour)},
		"newest":  {ExpiresAt: now.Add(time.Hour)},
	}

	shard.mu.Unlock()

	// Four live hosts; bound 2 evicts the two oldest survivors.
	c.cleanupShard(shard, 2)

	wantIndex := []string{"middle", "newest"}

	if len(shard.index) != len(wantIndex) {
		t.Fatalf("index = %v, want %v", shard.index, wantIndex)
	}

	for i, want := range wantIndex {
		if shard.index[i] != want {
			t.Fatalf("index[%d] = %q, want %q (index=%v)", i, shard.index[i], want, shard.index)
		}
	}

	for _, host := range []string{"oldest", "expired", "ghost"} {
		if _, ok := shard.cache[host]; ok {
			t.Fatalf("cache still holds %q after cleanup", host)
		}
	}

	for _, host := range wantIndex {
		if _, ok := shard.cache[host]; !ok {
			t.Fatalf("cache dropped live host %q", host)
		}
	}
}

// TestCleanupShard_ExpiryOnlyKeepsAllLive is the periodic-sweep contract: a negative bound removes
// expired entries and never evicts a live one.
func TestCleanupShard_ExpiryOnlyKeepsAllLive(t *testing.T) {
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

	now := time.Now()
	shard := &c.shards[0]

	shard.mu.Lock()

	shard.index = []string{"a", "b", "c"}
	shard.cache = map[string]*dnsRecord{
		"a": {ExpiresAt: now.Add(time.Hour)},
		"b": {ExpiresAt: now.Add(-time.Second)},
		"c": {ExpiresAt: now.Add(time.Hour)},
	}

	shard.mu.Unlock()

	c.cleanupShard(shard, -1)

	if len(shard.index) != 2 || shard.index[0] != "a" || shard.index[1] != "c" {
		t.Fatalf("index = %v, want [a c]", shard.index)
	}

	if _, ok := shard.cache["b"]; ok {
		t.Fatal("expired host b survived the sweep")
	}
}
