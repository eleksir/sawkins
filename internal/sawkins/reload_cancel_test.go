package sawkins

import (
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// TestUpdateConfig_CancelListBounded covers F-82: the cancel tracking slices must stay bounded across
// repeated updates. UpdateConfig no longer rotates contexts (F-137), so the startup pair stays live.
func TestUpdateConfig_CancelListBounded(t *testing.T) {
	t.Parallel()

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}
	t.Cleanup(func() { _ = resolver.Close() })

	cfg := &Config{Listen: "127.0.0.1", Port: 10809, ACLDefault: ACLAllow}

	server, err := NewServer(cfg, resolver)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	const reloads = 100

	for range reloads {
		if err := server.UpdateConfig(cfg, resolver); err != nil {
			t.Fatalf("UpdateConfig() error = %v", err)
		}
	}

	server.mu.Lock()
	resolveCancels := len(server.allResolveCancels)
	serverCancels := len(server.allServerCancels)
	server.mu.Unlock()

	if resolveCancels != 1 || serverCancels != 1 {
		t.Fatalf("after %d reloads: resolve cancels = %d, server cancels = %d; want 1 each",
			reloads, resolveCancels, serverCancels)
	}
}
