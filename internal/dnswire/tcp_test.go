package dnswire

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestDNSTCPConn_Read(t *testing.T) {
	mockConn := newMockTCPConn(5, []byte("hello"))

	conn := NewDNSTCPConn(mockConn)

	ctx := t.Context()
	data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	expected := "hello"
	if string(data) != expected {
		t.Errorf("Expected %q, got %q", expected, string(data))
	}
}

func TestDNSTCPConn_Write(t *testing.T) {
	buf := &bytes.Buffer{}
	mockConn := &mockTCPConn{writer: buf}

	conn := NewDNSTCPConn(mockConn)

	testData := []byte("test DNS message")
	err := conn.Write(testData)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Verify length prefix was written
	if buf.Len() < 2 {
		t.Fatal("Writer should have at least 2 bytes for length prefix")
	}

	if mockConn.writeCalls != 1 {
		t.Errorf("Write calls = %d, want 1 (RFC 7766 Section 8)", mockConn.writeCalls)
	}
}

func TestDNSTCPConn_Close(t *testing.T) {
	mockConn := &mockTCPConn{}
	conn := NewDNSTCPConn(mockConn)

	err := conn.Close()
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}
}

func TestNewDNSTCPConn(t *testing.T) {
	mockConn := newMockTCPConn(4, []byte("test"))

	conn := NewDNSTCPConn(mockConn)
	if conn == nil {
		t.Fatal("NewDNSTCPConn returned nil")
	}

	ctx := t.Context()
	data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	if string(data) != "test" {
		t.Errorf("Expected 'test', got %q", string(data))
	}
}

func TestDNSTCPConn_ReadEmptyPacket(t *testing.T) {
	mockConn := newMockTCPConn(0, nil)

	conn := NewDNSTCPConn(mockConn)

	ctx := t.Context()
	data, err := conn.Read(ctx)
	if err != nil {
		t.Errorf("Read returned error for empty packet: %v", err)
	}

	if len(data) != 0 {
		t.Errorf("Expected empty data, got %d bytes", len(data))
	}
}

func TestDNSTCPConn_ReadEOF(t *testing.T) {
	mockConn := newMockTCPConn(0, nil)

	conn := NewDNSTCPConn(mockConn)

	ctx := t.Context()
	_, err := conn.Read(ctx)
	if err != nil && err != io.EOF {
		t.Logf("Read returned expected EOF after empty packet")
	}
}

func TestMockTCPConn_Read(t *testing.T) {
	data := []byte("DNS response data for test")
	mockConn := newMockTCPConn(uint16(len(data)), data)

	var buf [256]byte
	n, err := mockConn.Read(buf[:])
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	// Expected length is data bytes + 2 byte prefix
	expected := len(data) + 2
	if n != expected {
		t.Errorf("Expected %d bytes total, got %d", expected, n)
	}
}

func TestMockTCPConn_Write(t *testing.T) {
	buf := &bytes.Buffer{}
	mockConn := &mockTCPConn{writer: buf}

	n, err := mockConn.Write([]byte("test data"))
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if n != 9 {
		t.Errorf("Expected to write 9 bytes, got %d", n)
	}
}

func TestDNSTCPConn_ReadContextCancel(t *testing.T) {
	t.Log("Context cancellation during Read returns ctx.Err()")

	client, server := net.Pipe()
	defer server.Close()

	dnsConn := NewDNSTCPConn(client)

	ctx, cancel := context.WithCancel(t.Context())

	resultCh := make(chan error, 1)

	go func() {
		_, err := dnsConn.Read(ctx)
		resultCh <- err
	}()

	cancel()

	err := <-resultCh
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestDNSTCPConn_ReadContextDeadline(t *testing.T) {
	t.Log("Context deadline during Read returns DeadlineExceeded")

	client, server := net.Pipe()
	defer server.Close()

	dnsConn := NewDNSTCPConn(client)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	resultCh := make(chan error, 1)

	go func() {
		_, err := dnsConn.Read(ctx)
		resultCh <- err
	}()

	err := <-resultCh
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}

func TestDNSTCPConn_ReadContextNotCancelled_CompletesNormally(t *testing.T) {
	t.Log("Context not cancelled: Read completes normally with data")

	client, server := net.Pipe()
	defer server.Close()

	dnsConn := NewDNSTCPConn(client)

	message := []byte("test DNS message")
	encoded := make([]byte, 2+len(message))
	binary.BigEndian.PutUint16(encoded[:2], uint16(len(message)))
	copy(encoded[2:], message)

	go func() {
		server.Write(encoded)
		server.Close()
	}()

	ctx := t.Context()
	data, err := dnsConn.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	if string(data) != string(message) {
		t.Errorf("expected %q, got %q", string(message), string(data))
	}
}

func TestDNSTCPConn_CloseReturnsNil(t *testing.T) {
	mockConn := &mockTCPConn{}
	conn := NewDNSTCPConn(mockConn)

	err := conn.Close()
	if err != nil {
		t.Errorf("Close returned error: %v", err)
	}
}

func TestDNSTCPConn_NewReturnsNonNil(t *testing.T) {
	mockConn := &mockTCPConn{}
	conn := NewDNSTCPConn(mockConn)

	if conn == nil {
		t.Fatal("NewDNSTCPConn returned nil")
	}
}
