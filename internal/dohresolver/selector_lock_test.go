package dohresolver

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"
)

// blockingTransport holds every probe until release is closed and records probe concurrency.
type blockingTransport struct {
	release  chan struct{}
	entered  chan struct{}
	mu       sync.Mutex
	probes   int
	inflight int
	maxIn    int
}

func (b *blockingTransport) Probe(ctx context.Context, _ string) error {
	b.mu.Lock()
	b.probes++
	b.inflight++
	if b.inflight > b.maxIn {
		b.maxIn = b.inflight
	}
	b.mu.Unlock()

	select {
	case b.entered <- struct{}{}:
	default:
	}

	select {
	case <-b.release:
	case <-ctx.Done():
	}

	b.mu.Lock()
	b.inflight--
	b.mu.Unlock()

	return nil
}

func (b *blockingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func (b *blockingTransport) Close() error { return nil }

// TestSelector_DoesNotHoldStateLockDuringProbe covers F-160: the per-upstream mutex must not be held
// across the probe's network I/O, and concurrent requests must not run more than one probe at once.
func TestSelector_DoesNotHoldStateLockDuringProbe(t *testing.T) {
	t.Parallel()

	blocking := &blockingTransport{release: make(chan struct{}), entered: make(chan struct{}, 1)}
	sel := newSelector(blocking, nil, nil)
	server := "https://dns.example/dns-query"
	state := sel.state(server)

	const workers = 4

	var wg sync.WaitGroup

	errs := make(chan error, workers)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server, http.NoBody)
			if err != nil {
				errs <- err

				return
			}

			_, err = sel.do(req, server, time.Second)
			errs <- err
		}()
	}

	select {
	case <-blocking.entered:
	case <-time.After(2 * time.Second):
		close(blocking.release)
		wg.Wait()

		t.Fatal("probe did not start")
	}

	if !state.mu.TryLock() {
		close(blocking.release)
		wg.Wait()

		t.Fatal("state mutex is held across the probe")
	}

	state.mu.Unlock()

	close(blocking.release)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("do() error = %v", err)
		}
	}

	blocking.mu.Lock()
	maxIn := blocking.maxIn
	blocking.mu.Unlock()

	if maxIn != 1 {
		t.Fatalf("concurrent probes = %d, want 1", maxIn)
	}
}
