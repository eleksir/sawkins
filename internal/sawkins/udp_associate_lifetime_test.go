package sawkins

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// failingWriteConn is a net.Conn whose Write always fails after recording the bytes it received. It
// isolates the error path of a handler without a live peer.
type failingWriteConn struct {
	writeErr error
	written  []byte
}

func (c *failingWriteConn) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (c *failingWriteConn) Write(p []byte) (int, error) {
	c.written = append(c.written, p...)

	return 0, c.writeErr
}

func (c *failingWriteConn) Close() error                     { return nil }
func (c *failingWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *failingWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingWriteConn) SetWriteDeadline(time.Time) error { return nil }
func (c *failingWriteConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
}
func (c *failingWriteConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}

// TestUDPAssociate_ReplyFailureClosesSocket reproduces F-125: when the success reply cannot be
// written, handleUDPAssociate returned with the relay UDP socket open. The port the reply would have
// advertised must be bindable again as soon as the handler returns.
func TestUDPAssociate_ReplyFailureClosesSocket(t *testing.T) {
	server := &Server{}

	conn := &failingWriteConn{writeErr: errors.New("write failed")}

	err := server.handleUDPAssociate(context.Background(), &Config{}, conn, "", "")
	if err == nil {
		t.Fatal("handleUDPAssociate() = nil, want a reply error")
	}

	if len(conn.written) < 10 {
		t.Fatalf("captured reply length = %d, want at least 10", len(conn.written))
	}

	if atyp := conn.written[3]; atyp != AddrTypeIPv4 {
		t.Fatalf("reply ATYP = 0x%02X, want 0x%02X", atyp, AddrTypeIPv4)
	}

	port := int(conn.written[8])<<8 | int(conn.written[9])

	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("relay socket port %d is still bound after the failed reply: %v", port, err)
	}

	ln.Close()
}
