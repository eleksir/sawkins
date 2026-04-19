package resolver

import (
	"testing"
	"time"
)

func TestRetryBackoff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		previous string
		next     string
		want     time.Duration
	}{
		{name: "first attempt", previous: "", next: "a", want: ServerSwitchBackoff},
		{name: "server switch", previous: "a", next: "b", want: ServerSwitchBackoff},
		{name: "server repeat", previous: "a", next: "a", want: ServerRepeatBackoff},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := RetryBackoff(tc.previous, tc.next); got != tc.want {
				t.Fatalf("RetryBackoff(%q, %q) = %v, want %v", tc.previous, tc.next, got, tc.want)
			}
		})
	}

	if ServerRepeatBackoff < 2*time.Second {
		t.Fatalf("ServerRepeatBackoff = %v, want at least 2s", ServerRepeatBackoff)
	}
}
