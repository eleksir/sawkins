package sawkins

import (
	"net"
	"testing"
	"time"
)

// TestRebind_EstablishedConnectionSurvivesReload covers F-67: a connection accepted before a reload
// must use the contexts installed by the reload, not the cancelled ones captured at accept time.
func TestRebind_EstablishedConnectionSurvivesReload(t *testing.T) {
	t.Parallel()

	echoPort := startEchoServer(t)
	ts := startTestServer(t, nil)

	conn := connectToServer(t, ts.port)
	t.Cleanup(func() { conn.Close() })

	greeting := []byte{0x05, 0x01, 0x00}
	if reply := sendAndReceive(t, conn, greeting, 2); reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting failed: got 0x%02X 0x%02X", reply[0], reply[1])
	}

	// The production reload path: same address, new config and resolver installed.
	newConfig := *ts.server.currentConfig()
	newConfig.Port = ts.port
	if err := ts.server.Rebind(&newConfig, ts.server.resolverPtr.Load()); err != nil {
		t.Fatalf("Rebind() error = %v", err)
	}

	request := buildConnectRequest(net.ParseIP("127.0.0.1"), uint16(echoPort))
	reply := sendAndReadSOCKS5Reply(t, conn, request)
	if reply[1] != ReplySuccess {
		t.Fatalf("CONNECT after reload: REP=0x%02X, want 0x00", reply[1])
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("relay write after reload failed: %v", err)
	}

	echoed, err := waitForData(t, conn, 2*time.Second)
	if err != nil {
		t.Fatalf("relay read after reload failed: %v", err)
	}

	if string(echoed) != "ping" {
		t.Fatalf("relay echoed %q, want %q", echoed, "ping")
	}
}
