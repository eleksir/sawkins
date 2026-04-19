package sawkins

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// listenAddrOf returns the address of the server's current listener, or "" when the listener is
// absent. It takes s.mu so a concurrent rebind cannot race the read.
func listenAddrOf(s *Server) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.ln == nil {
		return ""
	}

	return s.ln.Addr().String()
}

// dialAndNegotiate connects to addr, sends a no-auth SOCKS5 greeting, and returns the server's
// two-byte method selection.
func dialAndNegotiate(t *testing.T, addr string) (net.Conn, []byte) {
	t.Helper()

	dialer := net.Dialer{Timeout: 2 * time.Second}

	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}

	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		conn.Close()

		t.Fatalf("set deadline: %v", err)
	}

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()

		t.Fatalf("write greeting: %v", err)
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()

		t.Fatalf("read method selection from %s: %v", addr, err)
	}

	return conn, reply
}

// TestListenAndServe_RebindAddressChangeKeepsServing reproduces F-124: an address-changing Rebind
// closes the listener the accept loop is blocked on, so ListenAndServe returns and the process
// would exit. The new listener must accept a complete SOCKS5 greeting.
func TestListenAndServe_RebindAddressChangeKeepsServing(t *testing.T) {
	config := &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ResolveTimeout: 2,
		DNSMaxRetries:  intPtr(0),
	}

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	server, err := NewServer(config, resolver)
	if err != nil {
		resolver.Close()

		t.Fatalf("failed to create server: %v", err)
	}

	serveErr := make(chan error, 1)

	go func() {
		serveErr <- server.ListenAndServe()
	}()

	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Logf("shutdown error: %v", err)
		}

		resolver.Close()
	})

	var oldAddr string

	assertEventually(t, func() bool {
		oldAddr = listenAddrOf(server)

		return oldAddr != ""
	}, 2*time.Second, "server listener to be installed")

	conn, reply := dialAndNegotiate(t, oldAddr)
	conn.Close()

	if reply[1] != 0x00 {
		t.Fatalf("pre-rebind negotiation = 0x%02X, want 0x00", reply[1])
	}

	newConfig := *config
	if err := server.Rebind(&newConfig, resolver); err != nil {
		t.Fatalf("Rebind() error = %v", err)
	}

	var newAddr string

	assertEventually(t, func() bool {
		newAddr = listenAddrOf(server)

		return newAddr != "" && newAddr != oldAddr
	}, 2*time.Second, "server to install the rebound listener")

	conn, reply = dialAndNegotiate(t, newAddr)
	conn.Close()

	if reply[1] != 0x00 {
		t.Fatalf("post-rebind negotiation on %s = 0x%02X, want 0x00", newAddr, reply[1])
	}

	select {
	case err := <-serveErr:
		t.Fatalf("ListenAndServe exited after rebind: %v", err)
	default:
	}
}

// TestRebind_AppliesListenMode reproduces F-126: startup normalizes a wildcard listen host for
// ip_mode, but Rebind computed the address without that normalization, so an address-preserving
// reload failed to bind under the mode's network.
func TestRebind_AppliesListenMode(t *testing.T) {
	config := &Config{
		Listen:         "0.0.0.0",
		Port:           0,
		ServerMode:     dnsclient.ServerIPv6,
		ResolveTimeout: 2,
		DNSMaxRetries:  intPtr(0),
	}

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	server, err := NewServer(config, resolver)
	if err != nil {
		resolver.Close()

		t.Fatalf("failed to create server: %v", err)
	}

	serveErr := make(chan error, 1)

	go func() {
		serveErr <- server.ListenAndServe()
	}()

	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Logf("shutdown error: %v", err)
		}

		resolver.Close()
	})

	var addr string

	assertEventually(t, func() bool {
		addr = listenAddrOf(server)

		return addr != ""
	}, 2*time.Second, "server listener to be installed")

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split bound address %q: %v", addr, err)
	}

	if host != "::" {
		t.Skipf("ip_mode=ipv6 did not bind a wildcard IPv6 listener (bound %q)", addr)
	}

	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("parse bound port %q: %v", portStr, err)
	}

	newConfig := *config
	newConfig.Port = port

	if err := server.Rebind(&newConfig, resolver); err != nil {
		t.Fatalf("Rebind() with an unchanged effective address = %v", err)
	}

	if got := listenAddrOf(server); got != addr {
		t.Errorf("listener moved on an address-preserving reload: got %q, want %q", got, addr)
	}

	select {
	case err := <-serveErr:
		t.Fatalf("ListenAndServe exited after rebind: %v", err)
	default:
	}
}

// TestRebind_HostnameListenIsNotAnAddressChange reproduces F-145: the reload compared the configured
// host string with the resolved listener address, so a hostname listen looked changed on every
// reload and the rebind failed with "address already in use".
func TestRebind_HostnameListenIsNotAnAddressChange(t *testing.T) {
	config := &Config{
		Listen:         "localhost",
		Port:           0,
		ResolveTimeout: 2,
		DNSMaxRetries:  intPtr(0),
	}

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}

	server, err := NewServer(config, resolver)
	if err != nil {
		resolver.Close()

		t.Fatalf("failed to create server: %v", err)
	}

	serveErr := make(chan error, 1)

	go func() {
		serveErr <- server.ListenAndServe()
	}()

	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Logf("shutdown error: %v", err)
		}

		resolver.Close()
	})

	var addr string

	assertEventually(t, func() bool {
		addr = listenAddrOf(server)

		return addr != ""
	}, 2*time.Second, "server listener to be installed")

	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split bound address %q: %v", addr, err)
	}

	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("parse bound port %q: %v", portStr, err)
	}

	newConfig := *config
	newConfig.Port = port

	if err := server.Rebind(&newConfig, resolver); err != nil {
		t.Fatalf("Rebind() with a hostname listen = %v", err)
	}

	if got := listenAddrOf(server); got != addr {
		t.Errorf("listener moved on a hostname-preserving reload: got %q, want %q", got, addr)
	}

	select {
	case err := <-serveErr:
		t.Fatalf("ListenAndServe exited after rebind: %v", err)
	default:
	}
}
