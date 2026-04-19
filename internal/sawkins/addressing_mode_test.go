package sawkins

import (
	"strings"
	"testing"
)

// TestLoadConfig_RejectsUnknownAddressingModes reproduces F-131: unknown ip_resolve, ip_dns, and
// ip_mode values were silently mapped to defaults instead of being rejected like loglevel and
// acl_default.
func TestLoadConfig_RejectsUnknownAddressingModes(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		option string
	}{
		{"unknown ip_resolve", `{"port":1080,"ip_resolve":"ipv7"}`, "ip_resolve"},
		{"unknown ip_dns", `{"port":1080,"ip_dns":"ipvx"}`, "ip_dns"},
		{"unknown ip_mode", `{"port":1080,"ip_mode":"ipvz"}`, "ip_mode"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}

			err := parseConfig([]byte(tc.body), cfg)
			if err == nil {
				t.Fatalf("parseConfig() = nil, want a rejection for %s", tc.body)
			}

			if !strings.Contains(err.Error(), tc.option) {
				t.Fatalf("parseConfig() error = %v, want it to name %s", err, tc.option)
			}
		})
	}
}
