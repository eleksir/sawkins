package sawkins

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
)

// TestRelay_CopiesAcrossBufferSizes checks that the pooled default-size relay buffer and the
// non-pooled configured sizes both copy a payload larger than the buffer without corruption.
func TestRelay_CopiesAcrossBufferSizes(t *testing.T) {
	t.Parallel()

	payload := bytes.Repeat([]byte{0xAB}, 200000)

	for _, sizeKB := range []int{0, 64, 1024} {
		t.Run(fmt.Sprintf("relay_buffer_size=%d", sizeKB), func(t *testing.T) {
			t.Parallel()

			cfg := &Config{IdleTimeout: defaultIdleTimeout}
			if sizeKB > 0 {
				cfg.RelayBufferSize = sizeKB
			}

			clientPeer, clientConn := net.Pipe()
			serverPeer, serverConn := net.Pipe()

			defer clientConn.Close()
			defer serverConn.Close()

			type result struct {
				data []byte
				err  error
			}

			copied := make(chan result, 1)

			go func() {
				data := make([]byte, len(payload))
				_, err := io.ReadFull(serverPeer, data)
				_ = serverPeer.Close()

				copied <- result{data: data, err: err}
			}()

			go func() {
				_, _ = clientPeer.Write(payload)
				_ = clientPeer.Close()
			}()

			(&Server{}).relay(context.Background(), cfg, clientConn, serverConn)

			got := <-copied
			if got.err != nil {
				t.Fatalf("read relayed payload: %v", got.err)
			}

			if !bytes.Equal(got.data, payload) {
				t.Fatalf("relayed payload differs: got %d bytes, want %d", len(got.data), len(payload))
			}
		})
	}
}
