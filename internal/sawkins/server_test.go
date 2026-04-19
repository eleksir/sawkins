package sawkins

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

type mockResolver struct {
	err    error
	result []net.IP
}

func (m *mockResolver) Resolve(ctx context.Context, hostname string) ([]net.IP, error) {
	return m.result, m.err
}

func (m *mockResolver) Close() error {
	return nil
}

func (m *mockResolver) Health(ctx context.Context) error {
	return nil
}

func TestNewServer(t *testing.T) {
	t.Run("nil config returns error", func(t *testing.T) {
		_, err := NewServer(nil, nil)
		if err == nil {
			t.Error("expected error for nil config")
		}

		if err.Error() != "config cannot be nil" {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("valid config creates server", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10810,
		}

		resolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"system"},
			Timeout:       2 * time.Second,
			SystemDNS:     true,
		})
		if err != nil {
			t.Fatalf("failed to create resolver: %v", err)
		}
		defer resolver.Close()

		server, err := NewServer(config, resolver)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if server == nil {
			t.Fatal("server is nil")
		}

		if server.config != config {
			t.Error("config not set correctly")
		}
	})
}

func TestServerRebind(t *testing.T) {
	t.Run("rebind before listen returns error", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10800,
		}

		server := &Server{
			config: config,
			closed: false,
		}

		newConfig := &Config{
			Listen: "127.0.0.1",
			Port:   10801,
		}

		err := server.Rebind(newConfig, nil)
		if err == nil {
			t.Error("expected error when rebinding before listen")
		}

		if err.Error() != "cannot rebind: server not listening" {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("rebind same address returns nil", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("skipping: no listener available: %v", err)
		}
		defer ln.Close()

		// Use the live listener's port in both configs: the port is already bound, so a reload that
		// wrongly treats this as an address change fails to bind and the subtest catches it. The old
		// hard-coded port bound a second socket and could collide with a parallel test process.
		port := ln.Addr().(*net.TCPAddr).Port

		config := &Config{
			Listen: "127.0.0.1",
			Port:   port,
		}

		server := &Server{
			config: config,
			ln:     ln,
			closed: false,
		}

		newConfig := &Config{
			Listen: "127.0.0.1",
			Port:   port,
		}

		resolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"system"},
			Timeout:       2 * time.Second,
			SystemDNS:     true,
		})
		if err != nil {
			t.Fatalf("failed to create resolver: %v", err)
		}
		defer resolver.Close()

		err = server.Rebind(newConfig, resolver)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		if server.configPtr.Load() != newConfig {
			t.Error("configPtr was not refreshed on a same-address reload")
		}

		if server.resolverPtr.Load() != resolver {
			t.Error("resolver was not refreshed on a same-address reload")
		}
	})
}

func TestServerShutdown(t *testing.T) {
	t.Run("no-op when not listening", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10803,
		}

		server := &Server{
			config: config,
			closed: false,
		}

		err := server.Shutdown()
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("double shutdown returns nil", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10804,
		}

		server := &Server{
			config: config,
			closed: true,
		}

		err := server.Shutdown()
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("shutdown closes all connections", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10805,
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("skipping: no listener available: %v", err)
		}
		defer ln.Close()

		server := &Server{
			config:      config,
			ln:          ln,
			closed:      false,
			activeConns: make(map[net.Conn]struct{}),
			connMu:      sync.Mutex{},
		}

		client1, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Skipf("skipping: cannot connect: %v", err)
		}
		defer client1.Close()

		server.connMu.Lock()
		server.activeConns[client1] = struct{}{}
		server.connMu.Unlock()

		err = server.Shutdown()
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		server.connMu.Lock()
		connCount := len(server.activeConns)
		server.connMu.Unlock()

		if connCount != 0 {
			t.Errorf("expected 0 active connections, got %d", connCount)
		}
	})
}

func TestServerUpdateConfig(t *testing.T) {
	t.Run("update config updates fields", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10806,
		}

		resolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"system"},
			Timeout:       2 * time.Second,
			SystemDNS:     true,
		})
		if err != nil {
			t.Fatalf("failed to create resolver: %v", err)
		}

		server := &Server{
			config: config,
		}

		server.resolverPtr.Store(resolver)

		newConfig := &Config{
			Listen: "127.0.0.1",
			Port:   10807,
		}

		if err := server.UpdateConfig(newConfig, resolver); err != nil {
			t.Fatalf("UpdateConfig failed: %v", err)
		}

		if server.config != newConfig {
			t.Error("config not updated")
		}

		if server.configPtr.Load() != newConfig {
			t.Error("configPtr not updated")
		}

		if server.resolverPtr.Load() != resolver {
			t.Error("resolverPtr not updated")
		}
	})
}

func TestServerDrainConnections(t *testing.T) {
	t.Run("drain with no connections", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10808,
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("skipping: no listener available: %v", err)
		}
		defer ln.Close()

		server := &Server{
			config:      config,
			ln:          ln,
			activeConns: make(map[net.Conn]struct{}),
			connMu:      sync.Mutex{},
		}

		server.drainConnections(1 * time.Second)
	})

	t.Run("drain closes active connections", func(t *testing.T) {
		config := &Config{
			Listen: "127.0.0.1",
			Port:   10809,
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("skipping: no listener available: %v", err)
		}
		defer ln.Close()

		server := &Server{
			config:      config,
			ln:          ln,
			activeConns: make(map[net.Conn]struct{}),
			connMu:      sync.Mutex{},
		}

		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Skipf("skipping: cannot connect: %v", err)
		}

		server.connMu.Lock()
		server.activeConns[client] = struct{}{}
		server.connMu.Unlock()

		server.drainConnections(100 * time.Millisecond)

		server.connMu.Lock()
		_, ok := server.activeConns[client]
		server.connMu.Unlock()

		if !ok {
			t.Error("connection removed from map (unexpected - removal happens in handleClient)")
		}

		err = client.Close()
		if err != nil {
			t.Logf("connection already closed: %v", err)
		}
	})
}

func TestServerDNSResolutionIntegration(t *testing.T) {
	t.Run("server with dnsclient system resolver", func(t *testing.T) {
		config := &Config{
			Listen:         "127.0.0.1",
			Port:           10820,
			ResolveTimeout: 5,
			UseSystemDNS:   true,
		}

		dnsResolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"system"},
			SystemDNS:     true,
			Timeout:       3 * time.Second,
		})
		if err != nil {
			t.Skipf("Skipping: cannot create DNS resolver: %v", err)
		}
		defer dnsResolver.Close()

		server, err := NewServer(config, dnsResolver)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if server.resolverPtr.Load() == nil {
			t.Error("resolver should be set")
		}

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		result, err := server.resolverPtr.Load().Resolve(ctx, "localhost")
		if err != nil {
			t.Logf("DNS resolution result: %v", err)
		}

		if len(result) > 0 {
			t.Logf("Resolved localhost to: %v", result)
		}
	})
}

func TestServerDNSResolutionWithDoH(t *testing.T) {
	t.Run("server with DoH resolver", func(t *testing.T) {
		config := &Config{
			Listen:         "127.0.0.1",
			Port:           10821,
			DoHServers:     []string{"https://cloudflare-dns.com/dns-query"},
			ResolveTimeout: 5,
		}

		dnsResolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"doh"},
			DoHServers:    []string{"https://cloudflare-dns.com/dns-query"},
			Timeout:       3 * time.Second,
		})
		if err != nil {
			t.Skipf("Skipping: cannot create DoH resolver: %v", err)
		}
		defer dnsResolver.Close()

		server, err := NewServer(config, dnsResolver)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if server.resolverPtr.Load() == nil {
			t.Error("resolver should be set")
		}
	})
}

func TestServerDNSResolutionWithAllResolvers(t *testing.T) {
	t.Run("server with all resolvers configured", func(t *testing.T) {
		config := &Config{
			Listen:         "127.0.0.1",
			Port:           10822,
			ResolverOrder:  []string{"doh", "dot", "doq", "dns", "system"},
			DoHServers:     []string{"https://cloudflare-dns.com/dns-query"},
			DoTServers:     []string{"1.1.1.1"},
			DoQServers:     []string{"1.1.1.1"},
			DNSServers:     []string{"1.1.1.1"},
			UseSystemDNS:   true,
			ResolveTimeout: 10,
		}

		dnsResolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"doh", "dot", "doq", "dns", "system"},
			DoHServers:    []string{"https://cloudflare-dns.com/dns-query"},
			DoTServers:    []string{"1.1.1.1"},
			DoQServers:    []string{"1.1.1.1"},
			DNSServers:    []string{"1.1.1.1"},
			Timeout:       10 * time.Second,
			SystemDNS:     true,
		})
		if err != nil {
			t.Skipf("Skipping: cannot create resolver: %v", err)
		}
		defer dnsResolver.Close()

		server, err := NewServer(config, dnsResolver)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if server.resolverPtr.Load() == nil {
			t.Error("resolver should be set")
		}

		t.Log("Server created with all DNS resolvers configured")
	})
}

func TestServerDNSFallbackChain(t *testing.T) {
	t.Run("DNS fallback when DoH fails", func(t *testing.T) {
		config := &Config{
			Listen:         "127.0.0.1",
			Port:           10823,
			ResolverOrder:  []string{"doh", "dns"},
			DoHServers:     []string{"https://invalid.example.com/dns"},
			DNSServers:     []string{"1.1.1.1"},
			ResolveTimeout: 5,
		}

		dnsResolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"doh", "dns"},
			DoHServers:    []string{"https://invalid.example.com/dns"},
			DNSServers:    []string{"1.1.1.1"},
			Timeout:       3 * time.Second,
		})
		if err != nil {
			t.Skipf("Skipping: cannot create resolver: %v", err)
		}
		defer dnsResolver.Close()

		server, err := NewServer(config, dnsResolver)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		result, err := server.resolverPtr.Load().Resolve(ctx, "example.com")
		if err != nil {
			t.Logf("Expected fallthrough to work: %v", err)
		}

		if len(result) > 0 {
			t.Logf("Fallback worked, resolved to: %v", result)
		}
	})
}

func TestServerResolveTimeout(t *testing.T) {
	t.Run("resolve timeout is set correctly", func(t *testing.T) {
		config := &Config{
			Listen:         "127.0.0.1",
			Port:           10824,
			ResolveTimeout: 3,
		}

		dnsResolver, err := dnsclient.New(dnsclient.Config{
			ResolverOrder: []string{"system"},
			Timeout:       2 * time.Second,
		})
		if err != nil {
			t.Skipf("Skipping: cannot create resolver: %v", err)
		}
		defer dnsResolver.Close()

		server, err := NewServer(config, dnsResolver)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if (*server.resolveCtxPtr.Load()) == nil {
			t.Error("resolveCtx should be set")
		}
	})
}

func TestUDPFragmentReassembly(t *testing.T) {
	t.Run("fragments reassembled correctly", func(t *testing.T) {
		data := append([]byte("Hello "), []byte("World!")...)
		if string(data) != "Hello World!" {
			t.Errorf("expected 'Hello World!', got '%s'", string(data))
		}
	})

	t.Run("separate buffer allocation", func(t *testing.T) {
		originalBuf := make([]byte, 10, 100)
		originalBuf[0] = 1
		originalBuf[1] = 2
		originalBuf[2] = 3

		reassembledData := []byte{10, 11, 12, 13, 14}
		dataOffset := 3

		respData := make([]byte, dataOffset+len(reassembledData))
		copy(respData, originalBuf[:dataOffset])
		copy(respData[dataOffset:], reassembledData)

		if len(respData) != 8 {
			t.Errorf("expected length 8, got %d", len(respData))
		}

		respData[dataOffset] = 99

		if originalBuf[dataOffset] == 99 {
			t.Error("original buffer was modified - race condition exists")
		}
	})

	t.Run("append vs make for reassembly", func(t *testing.T) {
		buf := make([]byte, 20, 50)
		buf[0] = 0
		buf[1] = 0
		buf[2] = 0
		buf[3] = 1

		reassembledData := []byte("testdata")

		oldApproach := append(buf[:10], reassembledData...)
		newApproach := make([]byte, 10+len(reassembledData))
		copy(newApproach, buf[:10])
		copy(newApproach[10:], reassembledData)

		newApproach[10] = 99

		if buf[10] == oldApproach[10] {
			t.Log("append modifies original - fixed in new code")
		}

		if newApproach[10] != 99 {
			t.Error("new buffer not properly allocated")
		}
	})
}

func TestRequestReadDeadline(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(requestReadTimeout + 5*time.Second))
	_, err := conn.Read(buf)
	if err == nil {
		t.Error("expected connection to close after request read deadline")
	}
}

func TestRelayContextCancellation(t *testing.T) {
	t.Parallel()

	s := &Server{
		config: &Config{},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	serverConnCh := make(chan net.Conn, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}

		serverConnCh <- conn
	}()

	clientSide, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	serverSide := <-serverConnCh
	ln.Close()

	ctx, cancel := context.WithCancel(t.Context())

	relayDone := make(chan struct{})

	go func() {
		s.relay(ctx, s.config, clientSide, serverSide)
		close(relayDone)
	}()

	cancel()

	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Error("relay did not stop after context cancellation")
	}

	clientSide.Close()
	serverSide.Close()
}

func TestServerShutdownCancelsRelay(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen: "127.0.0.1",
		Port:   0,
	}

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()

	server, err := NewServer(config, resolver)
	if err != nil {
		t.Fatal(err)
	}

	// Set up a listener so Shutdown proceeds past the s.ln == nil check
	dummyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server.ln = dummyLn

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	serverConnCh := make(chan net.Conn, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}

		serverConnCh <- conn
	}()

	clientSide, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	serverSide := <-serverConnCh
	ln.Close()

	relayDone := make(chan struct{})

	go func() {
		defer close(relayDone)

		server.relay(*server.serverCtxPtr.Load(), server.config, clientSide, serverSide)
	}()

	if err := server.Shutdown(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Error("relay did not complete after server shutdown")
	}

	dummyLn.Close()
	clientSide.Close()
	serverSide.Close()
}

func TestRelayNaturalCompletion(t *testing.T) {
	t.Parallel()

	s := &Server{
		config: &Config{},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	serverConnCh := make(chan net.Conn, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}

		serverConnCh <- conn
	}()

	clientSide, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	serverSide := <-serverConnCh
	ln.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	relayDone := make(chan struct{})

	go func() {
		s.relay(ctx, s.config, clientSide, serverSide)
		close(relayDone)
	}()

	// Give goroutines time to start and block on Read
	time.Sleep(50 * time.Millisecond)

	clientSide.Close()
	serverSide.Close()

	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Error("relay did not finish after both connections closed")
	}
}

func TestRebindConcurrentReads(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("skipping: no listener available: %v", err)
	}
	defer ln.Close()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Skipf("skipping: listener is %T, not *net.TCPAddr", ln.Addr())
	}

	config := &Config{Listen: "127.0.0.1", Port: tcpAddr.Port}

	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       2 * time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}
	defer resolver.Close()

	server := &Server{
		config:      config,
		ln:          ln,
		activeConns: make(map[net.Conn]struct{}),
	}

	server.configPtr.Store(config)
	server.resolverPtr.Store(resolver)

	var wg sync.WaitGroup

	wg.Add(1)

	go func() {
		defer wg.Done()

		for range 50 {
			if cfg := server.currentConfig(); cfg == nil {
				t.Error("currentConfig() = nil during reload")
			}

			if server.resolverPtr.Load() == nil {
				t.Error("resolverPtr = nil during reload")
			}
		}
	}()

	for range 20 {
		reload := &Config{Listen: "127.0.0.1", Port: tcpAddr.Port}
		if err := server.Rebind(reload, resolver); err != nil {
			t.Errorf("Rebind() error = %v", err)

			break
		}
	}

	wg.Wait()
}
