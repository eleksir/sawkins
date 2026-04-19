package sawkins

import (
	"strings"
	"testing"
)

// TestLoadConfig_RejectsUnknownLogLevel covers F-84: every other enum is validated, so a loglevel typo
// must be reported instead of silently falling back to info.
func TestLoadConfig_RejectsUnknownLogLevel(t *testing.T) {
	t.Parallel()

	err := LoadConfig(writeConfigForTest(t, `{"port":1080,"loglevel":"warning"}`))
	if err == nil {
		t.Fatal("LoadConfig accepted an unknown loglevel")
	}

	if !strings.Contains(err.Error(), "loglevel") {
		t.Fatalf("error %q does not name loglevel", err)
	}
}

func TestLoadConfig_AcceptsKnownLogLevels(t *testing.T) {
	t.Parallel()

	for _, level := range []string{"debug", "info", "warn", "error"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()

			body := `{"port":1080,"loglevel":"` + level + `"}`

			if err := LoadConfig(writeConfigForTest(t, body)); err != nil {
				t.Fatalf("LoadConfig rejected loglevel %q: %v", level, err)
			}
		})
	}
}
