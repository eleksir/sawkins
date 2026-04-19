package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sawkins/internal/log"
	"sawkins/internal/sawkins"
)

// TestReloadConfig_LogOpenFailureKeepsLogging covers F-75: a reload that cannot open the new log file
// must keep the current writer, so the failure itself (and later events) remain observable.
func TestReloadConfig_LogOpenFailureKeepsLogging(t *testing.T) {
	dir := t.TempDir()
	oldLogPath := filepath.Join(dir, "old.log")
	path := filepath.Join(dir, "sawkins.json")

	oldLog, err := openLogFile(oldLogPath)
	if err != nil {
		t.Fatalf("open old log: %v", err)
	}

	log.Init("info", oldLog)

	prevConfigPath, prevServer, prevResolver := configPath, serverInstance, currentResolver
	t.Cleanup(func() {
		configPath, serverInstance, currentResolver = prevConfigPath, prevServer, prevResolver
		log.Init("info", os.Stderr)
	})

	cfgBody := `{
		"listen": "127.0.0.1",
		"port": 1080,
		"log": "` + oldLogPath + `",
		"loglevel": "info",
		"resolver_order": ["dns"],
		"dns_resolvers": ["127.0.0.1:1"]
	}`

	if err := os.WriteFile(path, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	configPath = path

	if err := sawkins.LoadConfig(path); err != nil {
		t.Fatalf("initial LoadConfig: %v", err)
	}

	prevCfg := sawkins.GlobalConfig.Load()
	res := newReloadResolver(t)
	currentResolver = res

	srv, err := sawkins.NewServer(prevCfg, res)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	serverInstance = srv

	// The replacement path cannot be opened: its parent directory does not exist.
	badLogPath := filepath.Join(dir, "missing", "new.log")
	badBody := strings.Replace(cfgBody, oldLogPath, badLogPath, 1)

	if err := os.WriteFile(path, []byte(badBody), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}

	reloadErr := reloadConfig()
	if reloadErr == nil {
		t.Fatal("reloadConfig reported success although the log file could not be opened")
	}

	t.Logf("reloadConfig err=%v", reloadErr)

	if got := sawkins.GlobalConfig.Load(); got != prevCfg {
		t.Fatal("GlobalConfig kept a configuration that was not applied")
	}

	// Logging must still reach the writer that was active before the failed reload.
	log.Infof("still-alive-marker")

	contents, err := os.ReadFile(oldLogPath)
	if err != nil {
		t.Fatalf("read old log: %v", err)
	}

	if !strings.Contains(string(contents), "still-alive-marker") {
		t.Fatalf("log line after the failed reopen was lost; old log content: %q", contents)
	}
}
