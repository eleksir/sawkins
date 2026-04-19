package dnsclient

import (
	"testing"

	"sawkins/internal/resolver"
)

func TestStrictPrivacy_RequiresEncryptedResolver(t *testing.T) {
	t.Parallel()

	_, err := New(Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{"127.0.0.1:53"},
		StrictPrivacy: true,
	})
	if err == nil {
		t.Fatal("New() error = nil, want a strict-privacy error")
	}
}

func TestStrictPrivacy_ExcludesCleartextResolvers(t *testing.T) {
	t.Parallel()

	r, err := New(Config{
		ResolverOrder: []string{"dot", "dns", "system"},
		DoTServers:    []string{"1.1.1.1"},
		DNSServers:    []string{"8.8.8.8:53"},
		SystemDNS:     true,
		StrictPrivacy: true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	composite, ok := r.composite.(*resolver.Composite)
	if !ok {
		t.Fatalf("composite type = %T, want *resolver.Composite", r.composite)
	}

	names := composite.ListResolvers()
	if len(names) != 1 || names[0] != "dot" {
		t.Fatalf("ListResolvers() = %v, want [dot]", names)
	}
}
