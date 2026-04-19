package sawkins

import (
	"os"
	"path/filepath"
	"testing"

	"sawkins/internal/dnsclient"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.hjson")

	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	return path
}

func TestLoadConfig_ACLDefault_ErrorOnInvalid(t *testing.T) {
	t.Run("invalid acl_default returns error", func(t *testing.T) {
		path := writeConfig(t, `{ acl_default: "alloww" }`)

		err := LoadConfig(path)
		if err == nil {
			t.Fatal("expected error for invalid acl_default")
		}
	})

	t.Run("acl_default allow is valid", func(t *testing.T) {
		path := writeConfig(t, `{ acl_default: "allow" }`)

		err := LoadConfig(path)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("acl_default deny is valid", func(t *testing.T) {
		path := writeConfig(t, `{ acl_default: "deny" }`)

		err := LoadConfig(path)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestResolveModeFromString(t *testing.T) {
	tests := []struct {
		input string
		want  dnsclient.ResolveMode
	}{
		{"ipv4", dnsclient.ResolveIPv4},
		{"ipv6", dnsclient.ResolveIPv6},
		{"ipv4-first", dnsclient.ResolveIPv4First},
		{"ipv6-first", dnsclient.ResolveIPv6First},
		{"unknown", dnsclient.ResolveIPv4First},
		{"", dnsclient.ResolveIPv4First},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ResolveModeFromString(tt.input)
			if got != tt.want {
				t.Errorf("ResolveModeFromString(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestDNSModeFromString(t *testing.T) {
	tests := []struct {
		input string
		want  dnsclient.DNSMode
	}{
		{"ipv4", dnsclient.DNSIPv4},
		{"ipv6", dnsclient.DNSIPv6},
		{"mixed", dnsclient.DNSMixed},
		{"unknown", dnsclient.DNSMixed},
		{"", dnsclient.DNSMixed},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := DNSModeFromString(tt.input)
			if got != tt.want {
				t.Errorf("DNSModeFromString(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestServerModeFromString(t *testing.T) {
	tests := []struct {
		input string
		want  dnsclient.ServerMode
	}{
		{"ipv4", dnsclient.ServerIPv4},
		{"ipv6", dnsclient.ServerIPv6},
		{"ipv4-first", dnsclient.ServerIPv4First},
		{"ipv6-first", dnsclient.ServerIPv6First},
		{"mixed", dnsclient.ServerMixed},
		{"unknown", dnsclient.ServerIPv4First},
		{"", dnsclient.ServerIPv4First},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ServerModeFromString(tt.input)
			if got != tt.want {
				t.Errorf("ServerModeFromString(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestLoadConfig_DrainTimeout_Capped(t *testing.T) {
	t.Run("drain_timeout 86400 capped to 120", func(t *testing.T) {
		path := writeConfig(t, `{ drain_timeout: 86400 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		cfg := GlobalConfig.Load()
		if cfg.DrainTimeout != 120 {
			t.Errorf("expected drain_timeout=120, got %d", cfg.DrainTimeout)
		}
	})

	t.Run("drain_timeout 30 unchanged", func(t *testing.T) {
		path := writeConfig(t, `{ drain_timeout: 30 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		cfg := GlobalConfig.Load()
		if cfg.DrainTimeout != 30 {
			t.Errorf("expected drain_timeout=30, got %d", cfg.DrainTimeout)
		}
	})

	t.Run("drain_timeout 0 defaults to 30", func(t *testing.T) {
		path := writeConfig(t, `{}`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		cfg := GlobalConfig.Load()
		if cfg.DrainTimeout != 30 {
			t.Errorf("expected drain_timeout=30, got %d", cfg.DrainTimeout)
		}
	})
}

func TestLoadConfig_RelayBufferSize_Default(t *testing.T) {
	t.Run("relay_buffer_size 0 defaults to 128", func(t *testing.T) {
		path := writeConfig(t, `{ relay_buffer_size: 0 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		cfg := GlobalConfig.Load()
		if cfg.RelayBufferSize != 128 {
			t.Errorf("expected relay_buffer_size=128, got %d", cfg.RelayBufferSize)
		}
	})

	t.Run("relay_buffer_size positive preserved", func(t *testing.T) {
		path := writeConfig(t, `{ relay_buffer_size: 256 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		cfg := GlobalConfig.Load()
		if cfg.RelayBufferSize != 256 {
			t.Errorf("expected relay_buffer_size=256, got %d", cfg.RelayBufferSize)
		}
	})
}

func TestLoadConfig_KeepAliveInterval_Validation(t *testing.T) {
	t.Run("keepalive_interval 3601 returns error", func(t *testing.T) {
		path := writeConfig(t, `{ keepalive_interval: 3601 }`)

		err := LoadConfig(path)
		if err == nil {
			t.Fatal("expected error for keepalive_interval > 3600")
		}
	})

	t.Run("keepalive_interval negative returns error", func(t *testing.T) {
		path := writeConfig(t, `{ keepalive_interval: -1 }`)

		err := LoadConfig(path)
		if err == nil {
			t.Fatal("expected error for negative keepalive_interval")
		}
	})

	t.Run("keepalive_interval 0 is valid", func(t *testing.T) {
		path := writeConfig(t, `{ keepalive_interval: 0 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("keepalive_interval 3600 is valid", func(t *testing.T) {
		path := writeConfig(t, `{ keepalive_interval: 3600 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestGlobalConfig_StoreAndLoad(t *testing.T) {
	t.Run("LoadConfig stores config in GlobalConfig", func(t *testing.T) {
		path := writeConfig(t, `{ port: 9999 }`)

		if err := LoadConfig(path); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		cfg := GlobalConfig.Load()
		if cfg.Port != 9999 {
			t.Errorf("expected port=9999, got %d", cfg.Port)
		}
	})
}
