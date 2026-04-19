package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
	"sawkins/internal/resolver"
	"sawkins/internal/sawkins"
)

func writeReloadConfig(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "sawkins.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	return path
}

const reloadValidConfig = `{
	"listen": "127.0.0.1",
	"port": 1080,
	"log": "stderr",
	"loglevel": "error",
	"resolver_order": ["dns"],
	"dns_resolvers": ["127.0.0.1:1"]
}`

const reloadBadACLConfig = `{
	"listen": "127.0.0.1",
	"port": 1080,
	"log": "stderr",
	"loglevel": "error",
	"resolver_order": ["dns"],
	"dns_resolvers": ["127.0.0.1:1"],
	"allow_ips": ["not-a-cidr"]
}`

func newResolverWithTimeout(timeout time.Duration) (*dnsclient.Resolver, error) {
	return dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:1"},
		Timeout:       timeout,
		MaxRetries:    1,
		CacheSize:     8,
		CacheShards:   2,
	})
}

func newReloadResolver(t *testing.T) *dnsclient.Resolver {
	t.Helper()

	r, err := newResolverWithTimeout(20 * time.Millisecond)
	if err != nil {
		t.Fatalf("dnsclient.New: %v", err)
	}

	return r
}

// resolverStillOpen reports whether the resolver answers anything other than "closed".
func resolverStillOpen(t *testing.T, r *dnsclient.Resolver) bool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	_, err := r.Resolve(ctx, "example.com")

	return !errors.Is(err, resolver.ErrClosed)
}

// TestApplyReload_BadConfigKeepsResolver covers F-74: an apply step that fails must report the failure
// and must not leave the resolver the server holds unusable.
func TestApplyReload_BadConfigKeepsResolver(t *testing.T) {
	res := newReloadResolver(t)

	oldCfg := &sawkins.Config{Listen: "127.0.0.1", Port: 1080, ACLDefault: sawkins.ACLAllow, ResolveTimeout: 2}
	srv, err := sawkins.NewServer(oldCfg, res)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	badCfg := &sawkins.Config{
		Listen:     "127.0.0.1",
		Port:       1080,
		AllowIPs:   []string{"not-a-cidr"},
		ACLDefault: sawkins.ACLAllow,
	}

	newRes := newReloadResolver(t)

	applyErr := applyReload(srv, badCfg, newRes)
	if applyErr == nil {
		t.Fatal("applyReload reported success for a config it could not apply")
	}

	t.Logf("applyReload err=%v", applyErr)

	if !resolverStillOpen(t, res) {
		t.Fatal("the resolver the server holds was closed by a failed apply")
	}
}

// TestReloadConfig_RejectedConfigKeepsResolver covers F-74 end to end: a reload whose configuration
// cannot be applied must report the error, keep the live resolver, and leave the global config alone.
func TestReloadConfig_RejectedConfigKeepsResolver(t *testing.T) {
	path := writeReloadConfig(t, reloadValidConfig)

	prevConfigPath, prevServer, prevResolver := configPath, serverInstance, currentResolver
	t.Cleanup(func() {
		configPath, serverInstance, currentResolver = prevConfigPath, prevServer, prevResolver
	})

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

	// The new file passes or fails validation depending on the layer under test; either way the
	// live state must be untouched and the failure must be reported.
	if err := os.WriteFile(path, []byte(reloadBadACLConfig), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}

	reloadErr := reloadConfig()
	if reloadErr == nil {
		t.Fatal("reloadConfig reported success for a config it could not apply")
	}

	t.Logf("reloadConfig err=%v", reloadErr)

	if currentResolver != res {
		t.Fatal("currentResolver was replaced by an unapplied configuration")
	}

	if got := sawkins.GlobalConfig.Load(); got != prevCfg {
		t.Fatal("GlobalConfig kept the unapplied configuration")
	}

	if !resolverStillOpen(t, res) {
		t.Fatal("the live resolver was closed by a failed reload")
	}
}
