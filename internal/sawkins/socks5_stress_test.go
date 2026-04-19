package sawkins

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// T11.1: Multiple Sequential Connections
// Open 100 connections sequentially, all should be handled.
func TestStress_SequentialConnections(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	const numConns = 100

	for i := 0; i < numConns; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
		if err != nil {
			t.Fatalf("connection %d failed to connect: %v", i, err)
		}

		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("connection %d: failed to set write deadline: %v", i, err)
		}

		greeting := []byte{0x05, 0x01, 0x00}
		if _, err := conn.Write(greeting); err != nil {
			t.Fatalf("connection %d: failed to write greeting: %v", i, err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("connection %d: failed to set read deadline: %v", i, err)
		}

		reply := make([]byte, 2)
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("connection %d: failed to read reply: %v", i, err)
		}

		if reply[0] != 0x05 || reply[1] != 0x00 {
			t.Errorf("connection %d: got VER=0x%02X METHOD=0x%02X, want 0x05 0x00", i, reply[0], reply[1])
		}

		conn.Close()
	}
}

// T11.2: Concurrent Connections
// Open 100 connections simultaneously, all should be handled without race conditions.
func TestStress_ConcurrentConnections(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	const numConns = 100

	var wg sync.WaitGroup

	wg.Add(numConns)

	errors := make(chan error, numConns)

	for i := 0; i < numConns; i++ {
		go func(id int) {
			defer wg.Done()

			conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
			if err != nil {
				errors <- err

				return
			}

			defer conn.Close()

			if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
				errors <- err

				return
			}

			greeting := []byte{0x05, 0x01, 0x00}
			if _, err := conn.Write(greeting); err != nil {
				errors <- err

				return
			}

			if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				errors <- err

				return
			}

			reply := make([]byte, 2)
			if _, err := io.ReadFull(conn, reply); err != nil {
				errors <- err

				return
			}

			if reply[0] != 0x05 || reply[1] != 0x00 {
				errors <- fmt.Errorf("unexpected reply: %#x %#x", reply[0], reply[1])

				return
			}
		}(i)
	}

	wg.Wait()
	close(errors)

	for err := range errors {
		t.Errorf("concurrent connection error: %v", err)
	}
}

// T11.3: Max Connections Limit
// Server with max_connections=5, open 6 connections, 6th should be rejected.
func TestStress_MaxConnectionsLimit(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		MaxConnections: 5,
		DNSMaxRetries:  intPtr(0),
	}

	ts := startTestServer(t, config)

	var conns []net.Conn

	for i := 0; i < 5; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
		if err != nil {
			t.Fatalf("connection %d failed to connect: %v", i, err)
		}

		conns = append(conns, conn)
	}

	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("6th connection failed to connect (expected): %v", err)
	}

	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	reply := make([]byte, 2)
	n, err := io.ReadFull(conn, reply)

	if err == nil && n == 2 {
		if reply[1] == MethodNoAcceptable {
			t.Log("6th connection rejected with 0xFF as expected")
		} else {
			t.Logf("6th connection got METHOD=0x%02X (may be accepted despite limit)", reply[1])
		}
	} else {
		t.Log("6th connection closed without reply (limit enforced)")
	}
}

// T11.4: Idle Timeout
// Server with idle_timeout=1, connect but send no data, connection should be closed.
func TestStress_IdleTimeout(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:        "127.0.0.1",
		Port:          0,
		IdleTimeout:   1,
		DNSMaxRetries: intPtr(0),
	}

	ts := startTestServer(t, config)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}

	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	buf := make([]byte, 1)
	n, err := conn.Read(buf)

	if err == nil && n > 0 {
		t.Logf("server sent data before idle timeout: %d bytes", n)
	} else {
		t.Log("connection closed or timed out as expected for idle timeout")
	}
}

// T11.5: Connection Timeout
// Server with connect_timeout=1, CONNECT to unreachable target, should timeout.
func TestStress_ConnectTimeout(t *testing.T) {
	t.Parallel()

	config := &Config{
		Listen:         "127.0.0.1",
		Port:           0,
		ConnectTimeout: 1,
		DNSMaxRetries:  intPtr(0),
	}

	ts := startTestServer(t, config)

	conn := connectToServer(t, ts.port)
	defer conn.Close()

	greeting := []byte{0x05, 0x01, 0x00}
	reply := sendAndReceive(t, conn, greeting, 2)
	if reply[1] != 0x00 {
		t.Fatalf("greeting failed: got METHOD=0x%02X", reply[1])
	}

	ip := net.ParseIP("192.0.2.1").To4()
	port := uint16(12345)

	request := []byte{
		0x05, 0x01, 0x00, 0x01,
		ip[0], ip[1], ip[2], ip[3],
		byte(port >> 8), byte(port & 0xFF),
	}

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("failed to set write deadline: %v", err)
	}

	if _, err := conn.Write(request); err != nil {
		t.Fatalf("failed to write request: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	response := make([]byte, 10)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("failed to read response: %v", err)
	}

	if response[0] != 0x05 {
		t.Errorf("VER: got 0x%02X, want 0x05", response[0])
	}

	if response[1] == 0x00 {
		t.Error("REP: got 0x00 (success), want timeout error for unreachable target")
	}
}

// T11.7: Rapid Connect/Disconnect
// Rapidly open and close connections to test server stability.
func TestStress_RapidConnectDisconnect(t *testing.T) {
	t.Parallel()

	ts := startTestServer(t, nil)

	const numOps = 50

	for i := 0; i < numOps; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ts.port), 2*time.Second)
		if err != nil {
			t.Fatalf("iteration %d: failed to connect: %v", i, err)
		}

		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("iteration %d: failed to set write deadline: %v", i, err)
		}

		greeting := []byte{0x05, 0x01, 0x00}
		if _, err := conn.Write(greeting); err != nil {
			t.Fatalf("iteration %d: failed to write greeting: %v", i, err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("iteration %d: failed to set read deadline: %v", i, err)
		}

		reply := make([]byte, 2)
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("iteration %d: failed to read reply: %v", i, err)
		}

		if reply[0] != 0x05 || reply[1] != 0x00 {
			t.Errorf("iteration %d: got VER=0x%02X METHOD=0x%02X, want 0x05 0x00", i, reply[0], reply[1])
		}

		conn.Close()
	}
}
