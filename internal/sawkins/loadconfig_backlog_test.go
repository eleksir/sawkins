package sawkins

import (
	"strconv"
	"testing"
)

// TestParseConfig_PreservesBacklog covers F-157: a backlog value inside the documented range must
// survive normalization unchanged. Only 0/negative select the default and only values above the
// maximum are capped.
func TestParseConfig_PreservesBacklog(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   int
		want int
	}{
		{name: "unset uses the default", in: 0, want: 128},
		{name: "negative uses the default", in: -5, want: 128},
		{name: "one is preserved", in: 1, want: 1},
		{name: "default is preserved", in: 128, want: 128},
		{name: "intermediate is preserved", in: 4096, want: 4096},
		{name: "maximum is preserved", in: maxConnectionBacklog, want: maxConnectionBacklog},
		{name: "over maximum is capped", in: maxConnectionBacklog + 1, want: maxConnectionBacklog},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var cfg Config

			body := []byte(`{"port": 1080, "backlog": ` + strconv.Itoa(tc.in) + `}`)
			if err := parseConfig(body, &cfg); err != nil {
				t.Fatalf("parseConfig(backlog=%d) error = %v", tc.in, err)
			}

			if cfg.ConnectionBacklog != tc.want {
				t.Fatalf("ConnectionBacklog = %d, want %d (configured %d)", cfg.ConnectionBacklog, tc.want, tc.in)
			}
		})
	}
}
