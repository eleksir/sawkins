package sawkins

import (
	"testing"
	"time"
)

// TestKeepAlivePeriod covers F-77: the documented default is 30 s, so an unset value must not fall
// through to the OS default and the floor guard must be reachable.
func TestKeepAlivePeriod(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		seconds int
		want    time.Duration
	}{
		{name: "unset uses the default", seconds: 0, want: 30 * time.Second},
		{name: "negative uses the default", seconds: -1, want: 30 * time.Second},
		{name: "explicit value is kept", seconds: 30, want: 30 * time.Second},
		{name: "one second is kept", seconds: 1, want: time.Second},
		{name: "one hour is kept", seconds: 3600, want: time.Hour},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := keepAlivePeriod(tc.seconds); got != tc.want {
				t.Fatalf("keepAlivePeriod(%d) = %v, want %v", tc.seconds, got, tc.want)
			}
		})
	}
}
