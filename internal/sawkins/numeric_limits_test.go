package sawkins

import (
	"strings"
	"testing"
)

// TestLoadConfig_NumericLimits covers F-66: the six resource-scaling knobs must reject a value above
// their ceiling instead of preallocating memory or spawning goroutines without bound.
func TestLoadConfig_NumericLimits(t *testing.T) {
	limits := []struct {
		option string
		max    string
		over   string
	}{
		{option: "cache_records_per_shard", max: "1000000", over: "1000001"},
		{option: "relay_buffer_size", max: "1024", over: "1025"},
		{option: "fragment_workers", max: "256", over: "257"},
		{option: "forward_workers", max: "256", over: "257"},
		{option: "fragment_queue_depth", max: "65536", over: "65537"},
		{option: "forward_queue_depth", max: "65536", over: "65537"},
	}

	for _, tc := range limits {
		t.Run(tc.option+" at max is accepted", func(t *testing.T) {
			path := writeConfig(t, "{"+tc.option+": "+tc.max+"}")

			if err := LoadConfig(path); err != nil {
				t.Fatalf("LoadConfig(%s=%s) error = %v", tc.option, tc.max, err)
			}
		})

		t.Run(tc.option+" over max is rejected", func(t *testing.T) {
			path := writeConfig(t, "{"+tc.option+": "+tc.over+"}")

			err := LoadConfig(path)
			if err == nil {
				t.Fatalf("LoadConfig(%s=%s) succeeded, want an error", tc.option, tc.over)
			}

			if !strings.Contains(err.Error(), tc.option) {
				t.Fatalf("error %q does not name %s", err, tc.option)
			}
		})
	}
}
