package dnscache

import (
	"errors"
	"testing"
	"time"
)

func TestSetNoData(t *testing.T) {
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

	c.SetNoData("nodata.example", 30*time.Second)

	if _, err := c.Get("nodata.example"); !errors.Is(err, ErrNoData) {
		t.Fatalf("Get() error = %v, want ErrNoData", err)
	}
}
