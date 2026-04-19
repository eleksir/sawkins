package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"sawkins/internal/sawkins"
)

// TestReloadConfig_UsesConfiguredResolveTimeout covers F-76: the reload path must derive the same DNS
// per-attempt timeout as the startup path, which is resolve_timeout seconds.
func TestReloadConfig_UsesConfiguredResolveTimeout(t *testing.T) {
	cases := []struct {
		name       string
		seconds    int
		oldTimeout time.Duration
	}{
		{name: "one second is not reduced", seconds: 1, oldTimeout: 5 * time.Second},
		{name: "two seconds", seconds: 2, oldTimeout: 5 * time.Second},
		{name: "five seconds", seconds: 5, oldTimeout: 2 * time.Second},
		{name: "thirty seconds", seconds: 30, oldTimeout: 2 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "sawkins.json")

			body := `{
				"listen": "127.0.0.1",
				"port": 1080,
				"log": "stderr",
				"loglevel": "error",
				"resolver_order": ["dns"],
				"dns_resolvers": ["127.0.0.1:1"],
				"resolve_timeout": ` + strconv.Itoa(tc.seconds) + `
			}`

			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			prevConfigPath, prevServer, prevResolver := configPath, serverInstance, currentResolver
			t.Cleanup(func() {
				configPath, serverInstance, currentResolver = prevConfigPath, prevServer, prevResolver
			})

			configPath = path

			if err := sawkins.LoadConfig(path); err != nil {
				t.Fatalf("initial LoadConfig: %v", err)
			}

			cfg := sawkins.GlobalConfig.Load()

			oldResolver, err := newResolverWithTimeout(tc.oldTimeout)
			if err != nil {
				t.Fatalf("dnsclient.New: %v", err)
			}

			currentResolver = oldResolver

			srv, err := sawkins.NewServer(cfg, oldResolver)
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			serverInstance = srv

			if err := reloadConfig(); err != nil {
				t.Fatalf("reloadConfig: %v", err)
			}

			if got := currentResolver.Timeout(); got != time.Duration(tc.seconds)*time.Second {
				t.Fatalf("reloaded resolver timeout = %v, want %v", got, time.Duration(tc.seconds)*time.Second)
			}
		})
	}
}
