package sawkins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfigForTest(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "sawkins.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	return path
}

// TestLoadConfig_RejectsInvalidCIDR covers F-73: a CIDR that NewACL cannot parse must be rejected by
// config validation, so `sawkins -t` cannot report a non-startable configuration as valid.
func TestLoadConfig_RejectsInvalidCIDR(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		body   string
		option string
	}{
		{
			name:   "invalid allow entry",
			body:   `{"port":1080,"allow_ips":["not-a-cidr"]}`,
			option: "allow_ips",
		},
		{
			name:   "invalid deny entry",
			body:   `{"port":1080,"deny_ips":["10.0.0.0/8","nope"]}`,
			option: "deny_ips",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := LoadConfig(writeConfigForTest(t, tc.body))
			if err == nil {
				t.Fatalf("LoadConfig accepted an invalid CIDR in %s", tc.option)
			}

			if !strings.Contains(err.Error(), tc.option) {
				t.Fatalf("error %q does not name %s", err, tc.option)
			}
		})
	}
}

// TestLoadConfig_AcceptsValidCIDRs guards against over-rejection.
func TestLoadConfig_AcceptsValidCIDRs(t *testing.T) {
	t.Parallel()

	body := `{
		"port": 1080,
		"allow_ips": ["192.168.0.0/16", " 2001:db8::/32 ", ""],
		"deny_ips": ["192.168.1.100/32"]
	}`

	if err := LoadConfig(writeConfigForTest(t, body)); err != nil {
		t.Fatalf("LoadConfig rejected valid CIDRs: %v", err)
	}
}
