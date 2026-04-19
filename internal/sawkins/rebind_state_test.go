package sawkins

import (
	"errors"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// closeFailListener stands in for the live listener when a rotation must fail: it delegates nothing
// and reports an error from Close, which is the only Rebind step that can fail after the new
// configuration has been committed.
type closeFailListener struct {
	addr net.Addr
}

// Accept is never called by this test: no accept loop runs.
func (l *closeFailListener) Accept() (net.Conn, error) { return nil, errors.New("not accepting") }

// Close always fails, which is the condition under test.
func (l *closeFailListener) Close() error { return errors.New("close failed") }

// Addr reports the endpoint the server is supposedly listening on.
func (l *closeFailListener) Addr() net.Addr { return l.addr }

// TestRebind_CloseFailureKeepsOldState covers F-161: when the old listener cannot be closed, Rebind
// returns an error, so the config, resolver, and ACL it already committed must be rolled back.
func TestRebind_CloseFailureKeepsOldState(t *testing.T) {
	t.Parallel()

	oldCfg := &Config{
		Listen:         "127.0.0.1",
		Port:           1080,
		ResolveTimeout: 2,
		DNSMaxRetries:  intPtr(0),
		AllowIPs:       []string{"10.0.0.0/8"},
	}

	oldResolver := newTestResolver(t)
	server, err := NewServer(oldCfg, oldResolver)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	oldACL := server.acl.Load()

	fake := &closeFailListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}}

	server.mu.Lock()
	server.publishListener(fake)
	server.mu.Unlock()

	newCfg := *oldCfg
	newCfg.Port = 0
	newCfg.AllowIPs = []string{"192.0.2.0/24"}

	newResolver := newTestResolver(t)

	rebindErr := server.Rebind(&newCfg, newResolver)
	if rebindErr == nil {
		t.Fatal("Rebind() error = nil, want the listener close failure")
	}

	if got := server.currentConfig(); got != oldCfg {
		t.Fatalf("config after a failed rebind = %p, want the previous %p", got, oldCfg)
	}

	if got := server.resolverPtr.Load(); got != oldResolver {
		t.Fatal("resolver after a failed rebind is not the previous resolver")
	}

	if got := server.acl.Load(); got != oldACL {
		t.Fatal("ACL after a failed rebind is not the previous ACL")
	}

	server.mu.Lock()
	currentListener := server.ln
	server.mu.Unlock()

	if currentListener != fake {
		t.Fatal("listener after a failed rebind is not the previous listener")
	}
}

// newTestResolver returns a system-only resolver that never dials.
func newTestResolver(t *testing.T) *dnsclient.Resolver {
	t.Helper()

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("dnsclient.New: %v", err)
	}

	t.Cleanup(func() { _ = resolver.Close() })

	return resolver
}
