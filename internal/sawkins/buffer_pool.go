package sawkins

import (
	"sync"
)

type (
	// udpResponseBuffer is a fixed-size read buffer. Keeping the array inside a pooled struct avoids
	// a slice-header allocation on every Put and keeps pooled capacity from growing with input size.
	udpResponseBuffer struct {
		data [udpResponseBufferSize]byte
	}

	// relayBuffer owns one fixed-size CONNECT copy buffer. The slice header lives inside the pooled
	// object so returning a buffer to the pool does not box a slice and allocate.
	relayBuffer struct {
		data []byte
	}
)

const (
	// udpResponseBufferSize is the largest UDP payload a SOCKS5 datagram can carry. A response read
	// must be able to hold a full datagram, because a short buffer silently truncates the read.
	udpResponseBufferSize = 65507
)

var (
	// udpResponseBufferPool recycles the per-datagram response read buffer. A forward worker handles
	// one datagram at a time, so a buffer is never shared by two goroutines.
	udpResponseBufferPool = sync.Pool{
		New: func() any {
			return new(udpResponseBuffer)
		},
	}

	// relayBufferPool recycles the default-size CONNECT copy buffers, which are the two largest
	// per-tunnel allocations (two buffers per relay). Buffers of a configured size are not pooled:
	// the pool would otherwise retain one object per distinct size without a bound.
	relayBufferPool = sync.Pool{
		New: func() any {
			return &relayBuffer{data: make([]byte, relayBufferSize)}
		},
	}
)

// acquireUDPResponseBuffer returns a pooled response buffer with its full length available.
func acquireUDPResponseBuffer() *udpResponseBuffer {
	return udpResponseBufferPool.Get().(*udpResponseBuffer)
}

// releaseUDPResponseBuffer returns a buffer to the pool. The caller must not use it afterwards.
func releaseUDPResponseBuffer(buf *udpResponseBuffer) {
	udpResponseBufferPool.Put(buf)
}

// acquireRelayBuffer returns a copy buffer of size bytes plus the pooled object to release, or a nil
// handle when the configured size is not pooled.
func acquireRelayBuffer(size int) ([]byte, *relayBuffer) {
	if size != relayBufferSize {
		return make([]byte, size), nil
	}

	buf := relayBufferPool.Get().(*relayBuffer)

	return buf.data[:relayBufferSize], buf
}

// releaseRelayBuffer returns a relay copy buffer to the pool. The relay must have stopped using it.
func releaseRelayBuffer(buf *relayBuffer) {
	if buf == nil || cap(buf.data) != relayBufferSize {
		return
	}

	buf.data = buf.data[:relayBufferSize]
	relayBufferPool.Put(buf)
}
