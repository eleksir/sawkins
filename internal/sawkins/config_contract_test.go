package sawkins

import (
	"context"
	"net"
	"testing"
	"time"

	"sawkins/internal/dnsclient"
)

// domainConnectRequest is a CONNECT request for example.com:80 (ATYP = domain).
func domainConnectRequest() []byte {
	host := "example.com"

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0x00, 0x50)

	return req
}

// TestHandleRequest_UnsetRetriesDoesNotPanic reproduces F-146: NewServer accepted a Config with no
// DNSMaxRetries, and the first domain request dereferenced the nil pointer. The resolve context is
// cancelled up front so the request fails without touching the network.
func TestHandleRequest_UnsetRetriesDoesNotPanic(t *testing.T) {
	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       100 * time.Millisecond,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}
	defer resolver.Close()

	server, err := NewServer(&Config{Listen: "127.0.0.1"}, resolver)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	// Fail the DNS stage immediately instead of resolving example.com.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	server.resolveCtxPtr.Store(&cancelled)

	conn := newMockConn(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000})
	conn.readBuf = domainConnectRequest()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("handleRequest panicked with an unset DNSMaxRetries: %v", r)
		}
	}()

	_ = server.handleRequest(&Config{Listen: "127.0.0.1"}, conn)
}

// TestNewServer_RejectsOversizeRelayBuffer pins the constructor contract: the relay buffer is
// multiplied by 1024 twice per tunnel, so a value LoadConfig rejects must not be accepted here.
func TestNewServer_RejectsOversizeRelayBuffer(t *testing.T) {
	resolver, err := dnsclient.New(dnsclient.Config{
		ResolverOrder: []string{"system"},
		Timeout:       time.Second,
		SystemDNS:     true,
	})
	if err != nil {
		t.Fatalf("failed to create resolver: %v", err)
	}
	defer resolver.Close()

	config := &Config{
		Listen:          "127.0.0.1",
		RelayBufferSize: maxRelayBufferSizeKB + 1,
	}

	if _, err := NewServer(config, resolver); err == nil {
		t.Fatalf("NewServer() with relay_buffer_size=%d = nil error, want a rejection", config.RelayBufferSize)
	}
}
