package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sawkins/internal/log"
	"sawkins/internal/sawkins"
)

// TestReloadConfig_AppliesLogLevelOnlyChange covers F-80: changing only `loglevel` must take effect on
// a reload, not only when the log path also changes.
func TestReloadConfig_AppliesLogLevelOnlyChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sawkins.json")

	body := `{
		"listen": "127.0.0.1",
		"port": 1080,
		"log": "stderr",
		"loglevel": "info",
		"resolver_order": ["dns"],
		"dns_resolvers": ["127.0.0.1:1"]
	}`

	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	prevConfigPath, prevServer, prevResolver := configPath, serverInstance, currentResolver
	t.Cleanup(func() {
		configPath, serverInstance, currentResolver = prevConfigPath, prevServer, prevResolver
		log.Init("info", os.Stderr)
	})

	log.Init("info", os.Stderr)

	configPath = path

	if err := sawkins.LoadConfig(path); err != nil {
		t.Fatalf("initial LoadConfig: %v", err)
	}

	cfg := sawkins.GlobalConfig.Load()
	res := newReloadResolver(t)
	currentResolver = res

	srv, err := sawkins.NewServer(cfg, res)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	serverInstance = srv

	if got := log.GetLevel(); got != "info" {
		t.Fatalf("initial level = %q, want info", got)
	}

	updated := strings.Replace(body, `"loglevel": "info"`, `"loglevel": "debug"`, 1)
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}

	if err := reloadConfig(); err != nil {
		t.Fatalf("reloadConfig: %v", err)
	}

	if got := log.GetLevel(); got != "debug" {
		t.Fatalf("level after reload = %q, want debug", got)
	}
}
