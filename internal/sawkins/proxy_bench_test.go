package sawkins

import (
	"context"
	"net"
	"testing"
	"time"
)

// startBenchUDPEcho starts a loopback UDP echo server for benchmark load and stops it on cleanup.
func startBenchUDPEcho(b *testing.B) *net.UDPAddr {
	b.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("echo socket: %v", err)
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		buf := make([]byte, 65507)

		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}

			if _, err := conn.WriteToUDP(buf[:n], remote); err != nil {
				return
			}
		}
	}()

	b.Cleanup(func() {
		_ = conn.Close()
		<-done
	})

	return conn.LocalAddr().(*net.UDPAddr)
}

// BenchmarkProcessForwardRequest measures one UDP ASSOCIATE forward/response cycle: the per-datagram
// outbound dial, query write, response read, and SOCKS5 UDP response build.
func BenchmarkProcessForwardRequest(b *testing.B) {
	echoAddr := startBenchUDPEcho(b)

	relayConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("relay socket: %v", err)
	}

	defer relayConn.Close()

	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("client socket: %v", err)
	}

	defer clientConn.Close()

	header := []byte{0, 0, 0, AddrTypeIPv4, 127, 0, 0, 1, 0, 80}
	req := &forwardRequest{
		clientAddr: clientConn.LocalAddr().(*net.UDPAddr),
		dstHost:    "127.0.0.1",
		dstPort:    echoAddr.Port,
		atyp:       AddrTypeIPv4,
		payload:    []byte("dns-query"),
		reqHeader:  header,
		headerLen:  len(header),
	}
	cfg := &Config{ResolveTimeout: 2}
	server := &Server{}
	drain := make([]byte, 2048)

	b.ReportAllocs()
	b.SetBytes(int64(len(req.payload)))

	for b.Loop() {
		server.processForwardRequest(context.Background(), cfg, req, relayConn)

		_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))

		if _, _, err := clientConn.ReadFromUDP(drain); err != nil {
			b.Fatalf("read response: %v", err)
		}
	}
}

// BenchmarkRelay measures the CONNECT relay buffer lifecycle over in-memory pipe pairs with the
// production idle-timeout wrapper applied (the default configuration path).
func BenchmarkRelay(b *testing.B) {
	cfg := &Config{IdleTimeout: defaultIdleTimeout}
	server := &Server{}
	payload := []byte("x")
	scratch := make([]byte, 64)

	b.ReportAllocs()

	for b.Loop() {
		clientPeer, clientConn := net.Pipe()
		serverPeer, serverConn := net.Pipe()

		writeDone := make(chan struct{})

		go func() {
			_, _ = clientPeer.Write(payload)
			_ = clientPeer.Close()
			close(writeDone)
		}()

		readDone := make(chan struct{})

		go func() {
			_, _ = serverPeer.Read(scratch)
			_ = serverPeer.Close()
			close(readDone)
		}()

		server.relay(context.Background(), cfg, clientConn, serverConn)

		<-writeDone
		<-readDone

		_ = clientConn.Close()
		_ = serverConn.Close()
	}
}
