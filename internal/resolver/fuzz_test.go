package resolver

import "testing"

// FuzzRetryBackoff asserts the two-value domain: a repeated server yields the RFC 1035 Section
// 4.2.1 minimum, a different server yields the short switch delay.
func FuzzRetryBackoff(f *testing.F) {
	f.Add("1.1.1.1:53", "1.1.1.1:53")
	f.Add("1.1.1.1:53", "8.8.8.8:53")
	f.Add("", "")

	f.Fuzz(func(t *testing.T, previous, next string) {
		got := RetryBackoff(previous, next)

		if previous == next {
			if got != ServerRepeatBackoff {
				t.Fatalf("RetryBackoff(%q, %q) = %s, want %s", previous, next, got, ServerRepeatBackoff)
			}

			return
		}

		if got != ServerSwitchBackoff {
			t.Fatalf("RetryBackoff(%q, %q) = %s, want %s", previous, next, got, ServerSwitchBackoff)
		}
	})
}
