package main

import (
	"strings"
	"testing"
)

const unstartableResolverConfig = `{
	"listen": "127.0.0.1",
	"port": 1080,
	"log": "stderr",
	"loglevel": "error",
	"resolver_order": ["doh"],
	"doh_resolvers": [],
	"strict_privacy": true
}`

// TestRun_ConfigTestRejectsUnstartableResolver reproduces F-143: -t validated only the config file,
// so a config whose resolver cannot be built was reported valid while run() rejected it.
func TestRun_ConfigTestRejectsUnstartableResolver(t *testing.T) {
	path := writeReloadConfig(t, unstartableResolverConfig)

	prevConfigPath, prevTestConfig := configPath, testConfig

	configPath, testConfig = path, true

	t.Cleanup(func() {
		configPath, testConfig = prevConfigPath, prevTestConfig
	})

	err := run()
	if err == nil {
		t.Fatal("run() with -t reported an unstartable resolver config as valid")
	}

	if !strings.Contains(err.Error(), "strict_privacy") {
		t.Fatalf("run() error = %v, want the resolver construction failure", err)
	}
}
