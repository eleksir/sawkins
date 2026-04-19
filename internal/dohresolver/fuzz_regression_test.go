package dohresolver

import (
	"math"
	"testing"
	"time"
)

// TestResponseAge_SaturatesHugeValue is the regression test for the duration overflow found by
// FuzzResponseAge. A huge Age must saturate, not wrap to a negative duration (RFC 8484 Section 5.1).
func TestResponseAge_SaturatesHugeValue(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{"empty", "", 0},
		{"valid", "120", 120 * time.Second},
		{"zero", "0", 0},
		{"negative", "-1", 0},
		{"signed", "+5", 0},
		{"not a number", "abc", 0},
		{"int64 max", "9223372036854775807", time.Duration(math.MaxInt64)},
		{"uint64 max", "18446744073709551615", time.Duration(math.MaxInt64)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := responseAge(tc.value)
			if got != tc.want {
				t.Fatalf("responseAge(%q) = %s, want %s", tc.value, got, tc.want)
			}
		})
	}
}
