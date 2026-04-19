package sawkins

import (
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// TestUpdateConfig_RebuildsACL covers F-54: the fallback reload path must apply the new allow/deny
// lists, not keep the ACL built at construction.
func TestUpdateConfig_RebuildsACL(t *testing.T) {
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

	server, err := NewServer(&Config{
		Listen:     "127.0.0.1",
		Port:       10808,
		ACLDefault: ACLAllow,
	}, resolver)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	if acl := server.acl.Load(); acl == nil || !acl.Allow("127.0.0.1") {
		t.Fatal("initial ACL should allow 127.0.0.1")
	}

	newConfig := &Config{
		Listen:     "127.0.0.1",
		Port:       10808,
		DenyIPs:    []string{"127.0.0.0/8"},
		ACLDefault: ACLAllow,
	}

	if err := server.UpdateConfig(newConfig, resolver); err != nil {
		t.Fatalf("UpdateConfig() error = %v", err)
	}

	if acl := server.acl.Load(); acl.Allow("127.0.0.1") {
		t.Fatal("ACL still allows 127.0.0.1 after deny_ips was installed")
	}
}
