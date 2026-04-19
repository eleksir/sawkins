package sawkins

import (
	"testing"
	"time"
)

// TestShutdown_DrainWaitsForGrace reproduces F-138: drainConnections closed every active connection
// immediately, so drain_timeout never provided a grace window.
func TestShutdown_DrainWaitsForGrace(t *testing.T) {
	echoPort := startEchoServer(t)

	ts := startTestServer(t, &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ResolveTimeout: 2,
		DNSMaxRetries:  intPtr(0),
		DrainTimeout:   2,
	})

	conn := connectToEchoServer(t, ts, echoPort)

	shutdownDone := make(chan error, 1)

	go func() {
		shutdownDone <- ts.server.Shutdown()
	}()

	assertEventually(t, func() bool {
		return ts.server.isClosed()
	}, 2*time.Second, "server to stop accepting")

	// The established tunnel must keep relaying inside the drain window.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("relay write during drain failed: %v", err)
	}

	echoed, err := waitForData(t, conn, 2*time.Second)
	if err != nil {
		t.Fatalf("relay aborted during the drain window: %v", err)
	}

	if string(echoed) != "ping" {
		t.Fatalf("relay echoed %q, want %q", echoed, "ping")
	}

	conn.Close()

	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown() did not return")
	}
}

// TestRebind_SameAddressKeepsActiveRelay reproduces F-137: a same-address reload cancelled every
// server context, so relay's context.AfterFunc reset each active tunnel.
func TestRebind_SameAddressKeepsActiveRelay(t *testing.T) {
	echoPort := startEchoServer(t)

	ts := startTestServer(t, nil)

	conn := connectToEchoServer(t, ts, echoPort)
	t.Cleanup(func() { conn.Close() })

	newConfig := *ts.server.currentConfig()
	newConfig.Port = ts.port

	if err := ts.server.Rebind(&newConfig, ts.server.resolverPtr.Load()); err != nil {
		t.Fatalf("Rebind() error = %v", err)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("relay write after a same-address reload failed: %v", err)
	}

	echoed, err := waitForData(t, conn, 2*time.Second)
	if err != nil {
		t.Fatalf("relay was reset by a same-address reload: %v", err)
	}

	if string(echoed) != "ping" {
		t.Fatalf("relay echoed %q, want %q", echoed, "ping")
	}
}
