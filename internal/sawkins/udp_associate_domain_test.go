package sawkins

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// Campaign 15 F-149 regression: a UDP ASSOCIATE target names the client's expected source endpoint,
// not a destination to resolve. The server must not issue a DNS query for it, and an unresolvable
// client source must not turn a valid association into REP 0x04 (S5-025 makes filtering a MAY).
func TestUDPAssociate_DomainTargetDoesNotRequireResolution(t *testing.T) {
	t.Parallel()

	res, queries := newCountingDNSResolver(t)
	ts := startServerWithResolver(t, &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ResolveTimeout: 1,
		IdleTimeout:    defaultIdleTimeout,
		DNSMaxRetries:  intPtr(0),
	}, res)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := sendAndReceive(t, conn, []byte{0x05, 0x01, 0x00}, 2)
	if greeting[0] != ProtocolVersion || greeting[1] != MethodNoAuth {
		t.Fatalf("greeting reply = % x, want 05 00", greeting)
	}

	// UDP ASSOCIATE, ATYP=domain, DST.ADDR="x.test", DST.PORT=0.
	request := []byte{0x05, 0x03, 0x00, 0x03, 0x06, 'x', '.', 't', 'e', 's', 't', 0x00, 0x00}

	reply := sendAndReadSOCKS5Reply(t, conn, request)
	if reply[1] != ReplySuccess {
		t.Fatalf("UDP ASSOCIATE REP = 0x%02X, want 0x00 (the target is a client source hint)", reply[1])
	}

	if got := queries(); got != 0 {
		t.Errorf("DNS queries issued for a UDP ASSOCIATE domain target = %d, want 0", got)
	}
}

// Guard: CONNECT with a domain target must still resolve (removing the UDP ASSOCIATE query must not
// remove the resolution CONNECT depends on).
func TestConnect_DomainTargetStillResolves(t *testing.T) {
	t.Parallel()

	res, queries := newCountingDNSResolver(t)
	ts := startServerWithResolver(t, &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ResolveTimeout: 1,
		IdleTimeout:    defaultIdleTimeout,
		DNSMaxRetries:  intPtr(0),
	}, res)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := sendAndReceive(t, conn, []byte{0x05, 0x01, 0x00}, 2)
	if greeting[0] != ProtocolVersion || greeting[1] != MethodNoAuth {
		t.Fatalf("greeting reply = % x, want 05 00", greeting)
	}

	// CONNECT, ATYP=domain, DST.ADDR="x.test", DST.PORT=1. The dead DNS counter never answers, so
	// the reply is a failure; the assertion is that the resolver was consulted.
	request := []byte{0x05, 0x01, 0x00, 0x03, 0x06, 'x', '.', 't', 'e', 's', 't', 0x00, 0x01}

	reply := sendAndReadSOCKS5Reply(t, conn, request)
	if reply[1] == ReplySuccess {
		t.Fatalf("CONNECT to an unresolvable name unexpectedly succeeded: % x", reply)
	}

	if got := queries(); got == 0 {
		t.Error("CONNECT with a domain target issued no DNS query")
	}
}

// newCountingDNSResolver returns a resolver whose upstream is a UDP socket that counts queries and
// never answers. Any lookup therefore times out after the short transport timeout.
func newCountingDNSResolver(t *testing.T) (*dnsclient.Resolver, func() int64) {
	t.Helper()

	var queries atomic.Int64

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen counting DNS: %v", err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 512)

		for {
			n, _, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}

			if n > 0 {
				queries.Add(1)
			}
		}
	}()

	res, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"dns"},
		DNSServers:    []string{conn.LocalAddr().String()},
		Timeout:       300 * time.Millisecond,
		MaxRetries:    1,
	})
	if err != nil {
		t.Fatalf("dnsclient.New: %v", err)
	}

	t.Cleanup(func() { _ = res.Close() })

	return res, queries.Load
}

// startServerWithResolver starts a SOCKS5 server with an explicit resolver on a random port.
func startServerWithResolver(t *testing.T, cfg *Config, res *dnsclient.Resolver) *testServer {
	t.Helper()

	server, err := NewServer(cfg, res)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	lc := &net.ListenConfig{}

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	server.ln = ln

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}

			server.addConnection(conn)
			go server.handleClient(conn)
		}
	}()

	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Logf("shutdown error: %v", err)
		}
	})

	return &testServer{server: server, port: ln.Addr().(*net.TCPAddr).Port}
}
