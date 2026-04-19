package main

import (
	"testing"
	"time"

	"sawkins/internal/sawkins"
)

// TestResolverConfig_PlumbsMaxRetries covers F-55: the top-level dns_max_retries knob must reach
// dnsclient.Config.MaxRetries, where it controls the transport attempt count.
func TestResolverConfig_PlumbsMaxRetries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  int
		want int
	}{
		{name: "zero retries means one attempt", cfg: 0, want: 1},
		{name: "one", cfg: 1, want: 1},
		{name: "five", cfg: 5, want: 5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			value := tc.cfg
			cfg := &sawkins.Config{
				DNSMaxRetries:  &value,
				ResolveTimeout: 2,
			}

			got := resolverConfig(cfg, 2*time.Second)
			if got.MaxRetries != tc.want {
				t.Fatalf("MaxRetries = %d, want %d", got.MaxRetries, tc.want)
			}

			if got.Timeout != 2*time.Second {
				t.Fatalf("Timeout = %v, want 2s", got.Timeout)
			}
		})
	}
}
