package dnsclient

import (
	"context"
	"errors"
	"testing"
	"time"

	"sawkins/internal/dnscache"
	"sawkins/internal/resolver"
)

func TestResolve_NODATACached(t *testing.T) {
	t.Parallel()

	r := newNegativeTestResolver(t)
	r.composite = &mockResolver{
		err: &resolver.NegativeTTLError{Err: resolver.ErrNoData, TTL: 120 * time.Second},
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	ips, err := r.Resolve(ctx, "nodata.example")
	if err != nil || len(ips) != 0 {
		t.Fatalf("Resolve() = (%v, %v), want (empty, nil)", ips, err)
	}

	if _, err := r.Cache.Get("nodata.example"); !errors.Is(err, dnscache.ErrNoData) {
		t.Fatalf("cache Get() error = %v, want cached NODATA", err)
	}

	// The second call is served from the cache and still returns an empty answer.
	ips, err = r.Resolve(ctx, "nodata.example")
	if err != nil || len(ips) != 0 {
		t.Fatalf("cached Resolve() = (%v, %v), want (empty, nil)", ips, err)
	}
}
