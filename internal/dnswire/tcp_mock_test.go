package dnswire

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"time"
)

// mockTCPConn is a mock TCP connection for testing.
type mockTCPConn struct {
	buf        *bytes.Buffer
	writer     *bytes.Buffer
	writeCalls int
}

// newMockTCPConn creates a mock TCP connection with pre-written data.
func newMockTCPConn(length uint16, data []byte) *mockTCPConn {
	buf := &bytes.Buffer{}

	if err := binary.Write(buf, binary.BigEndian, length); err != nil {
		return nil
	}

	buf.Write(data)

	return &mockTCPConn{buf: buf}
}

// Read reads from the mock buffer.
func (m *mockTCPConn) Read(p []byte) (int, error) {
	if m.buf == nil {
		return 0, io.EOF
	}

	n, err := m.buf.Read(p)

	if n == 0 && err == io.EOF {
		return 0, io.EOF
	}

	return n, err
}

// Write writes to the mock writer buffer.
func (m *mockTCPConn) Write(p []byte) (int, error) {
	m.writeCalls++

	if m.writer != nil {
		return m.writer.Write(p)
	}

	return len(p), nil
}

// Close closes the mock connection.
func (m *mockTCPConn) Close() error {
	return nil
}

// LocalAddr returns a mock local address.
func (m *mockTCPConn) LocalAddr() net.Addr {
	return &net.TCPAddr{}
}

// RemoteAddr returns a mock remote address.
func (m *mockTCPConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

// SetDeadline sets the deadline.
func (m *mockTCPConn) SetDeadline(_ time.Time) error {
	return nil
}

// SetReadDeadline sets the read deadline.
func (m *mockTCPConn) SetReadDeadline(_ time.Time) error {
	return nil
}

// SetWriteDeadline sets the write deadline.
func (m *mockTCPConn) SetWriteDeadline(_ time.Time) error {
	return nil
}
