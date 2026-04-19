package dnswire

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

type (
	// DNSTCPConn wraps a TCP connection for DNS protocol with length prefix handling.
	DNSTCPConn struct {
		conn   net.Conn
		reader *TCPReader
	}

	// TCPReader reads DNS messages from a TCP stream.
	TCPReader struct {
		conn net.Conn
		buf  []byte
	}
)

// Error variables for TCP connection operations.
var (
	ErrClosedConnection    = errors.New("connection closed")
	ErrNoContext           = errors.New("context not set")
	ErrPacketTooLarge      = errors.New("TCP packet exceeds maximum size")
	ErrInvalidLengthPrefix = errors.New("invalid length prefix in TCP packet")
	ErrEmptyPacket         = errors.New("empty DNS message cannot be framed")
)

// NewDNSTCPConn creates a new DNS TCP connection wrapper.
func NewDNSTCPConn(conn net.Conn) *DNSTCPConn {
	return &DNSTCPConn{
		conn:   conn,
		reader: newTCPReader(conn),
	}
}

// Read reads a DNS message from the TCP connection.
func (d *DNSTCPConn) Read(ctx context.Context) ([]byte, error) {
	if d.reader == nil {
		return nil, ErrClosedConnection
	}

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			if d.conn != nil {
				d.conn.Close()
			}

		case <-done:
		}
	}()

	data, err := d.reader.read()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, err
	}

	return data, nil
}

// Write writes a DNS message to the TCP connection with length prefix.
func (d *DNSTCPConn) Write(p []byte) error {
	msgLen := len(p)
	if msgLen > 65535 {
		return ErrPacketTooLarge
	}

	// RFC 7766 Section 8: pass the length field and the message to the TCP layer together.
	framed := make([]byte, 2+msgLen)
	binary.BigEndian.PutUint16(framed[:2], uint16(msgLen))
	copy(framed[2:], p)

	_, err := d.conn.Write(framed)

	return err
}

// Close closes the underlying connection.
func (d *DNSTCPConn) Close() error {
	if d.conn != nil {
		err := d.conn.Close()

		d.conn = nil
		d.reader = nil

		return err
	}

	return nil
}

// IsClosed returns true if the connection is closed.
func (d *DNSTCPConn) IsClosed() bool {
	return d.conn == nil
}

// newTCPReader creates a new TCP reader.
func newTCPReader(conn net.Conn) *TCPReader {
	return &TCPReader{
		conn: conn,
		buf:  make([]byte, 0, 512),
	}
}

func (r *TCPReader) read() ([]byte, error) {
	if r.conn == nil {
		return nil, ErrClosedConnection
	}

	var lengthBytes [2]byte

	if _, err := io.ReadFull(r.conn, lengthBytes[:]); err != nil {
		return nil, err
	}

	msgLen := binary.BigEndian.Uint16(lengthBytes[:])

	if msgLen == 0 {
		return []byte{}, nil
	}

	buf := make([]byte, msgLen)

	var bytesRead int

	for bytesRead < int(msgLen) {
		n, err := r.conn.Read(buf[bytesRead:])
		if err != nil {
			return nil, err
		}

		bytesRead += n
	}

	return buf, nil
}

// SetKeepAlive sets keep-alive for the underlying TCP connection.
func (d *DNSTCPConn) SetKeepAlive(duration time.Duration) error {
	if d.conn == nil {
		return ErrClosedConnection
	}

	tcpConn, ok := d.conn.(*net.TCPConn)
	if !ok {
		return nil
	}

	if err := tcpConn.SetKeepAlive(true); err != nil {
		return err
	}

	return tcpConn.SetKeepAlivePeriod(duration)
}

// SetReadDeadline sets the read deadline.
func (d *DNSTCPConn) SetReadDeadline(deadline time.Time) error {
	if d.conn != nil {
		return d.conn.SetReadDeadline(deadline)
	}

	return nil
}

// SetWriteDeadline sets the write deadline.
func (d *DNSTCPConn) SetWriteDeadline(deadline time.Time) error {
	if d.conn != nil {
		return d.conn.SetWriteDeadline(deadline)
	}

	return nil
}
