package dnsclient

import (
	"context"
	"testing"
	"time"
)

func resolveLocalhost(t *testing.T, cfg Config) []string {
	t.Helper()

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t.Cleanup(func() { _ = r.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ips, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Fatalf("Resolve(localhost): %v", err)
	}

	result := make([]string, 0, len(ips))

	for _, ip := range ips {
		result = append(result, ip.String())
	}

	return result
}

// TestUseSystemDNS_IndependentFallback covers F-83: use_system_dns must add the system resolver even
// when resolver_order does not mention "system".
func TestUseSystemDNS_IndependentFallback(t *testing.T) {
	t.Parallel()

	ips := resolveLocalhost(t, Config{
		ResolverOrder: []string{"doh"},
		SystemDNS:     true,
		Timeout:       time.Second,
	})
	if len(ips) == 0 {
		t.Fatal("the system resolver returned no addresses")
	}

	t.Logf("system fallback resolved localhost to %v", ips)
}

// TestUseSystemDNS_DoesNotDuplicate keeps an explicit "system" entry working.
func TestUseSystemDNS_DoesNotDuplicate(t *testing.T) {
	t.Parallel()

	ips := resolveLocalhost(t, Config{
		ResolverOrder: []string{"system"},
		SystemDNS:     true,
		Timeout:       time.Second,
	})
	if len(ips) == 0 {
		t.Fatal("the system resolver returned no addresses")
	}
}

// TestUseSystemDNS_OffKeepsEmptyChain guards against adding the system resolver when the knob is off.
func TestUseSystemDNS_OffKeepsEmptyChain(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{ResolverOrder: []string{"doh"}}); err == nil {
		t.Fatal("expected no resolvers configured with use_system_dns off")
	}
}

// TestUseSystemDNS_StrictPrivacySkipsCleartext keeps the Strict Privacy contract: the system resolver
// is cleartext and must not be added implicitly.
func TestUseSystemDNS_StrictPrivacySkipsCleartext(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{
		ResolverOrder: []string{"doh"},
		SystemDNS:     true,
		StrictPrivacy: true,
	}); err == nil {
		t.Fatal("strict privacy accepted a cleartext-only chain")
	}
}
