package dohresolver

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"sawkins/internal/dohtransport"
)

type (
	// protocol identifies one DoH HTTP-version plugin.
	protocol int

	// protocolState is the sticky HTTP-version choice for one upstream.
	protocolState struct {
		// probing is non-nil while one request probes this upstream; other requests wait on it
		// instead of holding mu across the probe's network I/O. It is first so the GC's pointer
		// scan stays within the first word.
		probing  chan struct{}
		mu       sync.Mutex
		selected protocol
	}

	// selector probes an upstream once, remembers the negotiated HTTP version, and routes
	// every later request for that upstream through the same transport plugin.
	selector struct {
		states     map[string]*protocolState
		transports []dohtransport.Transport
		mu         sync.Mutex
	}
)

const (
	protocolHTTP3 protocol = iota
	protocolHTTP2
	protocolHTTP11
	// protocolUnprobed means no HTTP version has been selected for an upstream yet.
	protocolUnprobed protocol = -1
)

// String returns the HTTP-version label used in logs and test failures.
func (p protocol) String() string {
	switch p {
	case protocolHTTP3:
		return "h3"
	case protocolHTTP2:
		return "h2"
	case protocolHTTP11:
		return "http/1.1"
	case protocolUnprobed:
		return "unprobed"
	default:
		return "unknown"
	}
}

// newSelector builds a selector whose transports are in probe order: HTTP/3, HTTP/2,
// HTTP/1.1.
func newSelector(transports ...dohtransport.Transport) *selector {
	return &selector{
		transports: transports,
		states:     make(map[string]*protocolState),
	}
}

func (s *selector) state(server string) *protocolState {
	s.mu.Lock()
	defer s.mu.Unlock()

	state, ok := s.states[server]
	if !ok {
		state = &protocolState{selected: protocolUnprobed}
		s.states[server] = state
	}

	return state
}

// do sends req through the selected plugin. The first request probes the upstream; a
// transport failure falls through to the next lower HTTP version instead of leaving the
// upstream stuck on a version that does not complete a DoH exchange.
func (s *selector) do(req *http.Request, server string, probeTimeout time.Duration) (*http.Response, error) {
	state := s.state(server)

	var (
		lastErr error
		start   protocol
	)

	attemptReq := req

	for {
		selected, wait, err := s.acquire(req.Context(), state, server, probeTimeout, start)
		if err != nil {
			return nil, err
		}

		if wait != nil {
			select {
			case <-wait:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}

			continue
		}

		response, err := s.transports[selected].RoundTrip(attemptReq)
		if err == nil {
			return response, nil
		}

		lastErr = err

		state.mu.Lock()

		if state.selected == selected {
			state.selected = protocolUnprobed
		}

		state.mu.Unlock()

		start = selected + 1
		if int(start) >= len(s.transports) {
			return nil, lastErr
		}

		attemptReq, err = cloneRequest(req)
		if err != nil {
			return nil, lastErr
		}
	}
}

// acquire returns the selected protocol, or a channel to wait on when another request is already
// probing this upstream. The state mutex is not held across the probe's network I/O, so a slow or
// dead upstream blocks only the probe, not every other request's state transition.
func (s *selector) acquire(ctx context.Context, state *protocolState, server string, probeTimeout time.Duration, start protocol) (protocol, <-chan struct{}, error) {
	state.mu.Lock()

	if state.selected != protocolUnprobed {
		selected := state.selected
		state.mu.Unlock()

		return selected, nil, nil
	}

	if state.probing != nil {
		wait := state.probing
		state.mu.Unlock()

		return protocolUnprobed, wait, nil
	}

	probeDone := make(chan struct{})

	state.probing = probeDone

	state.mu.Unlock()

	selected, err := s.probeFrom(ctx, server, probeTimeout, start)

	state.mu.Lock()

	if err == nil {
		state.selected = selected
	}

	state.probing = nil

	close(probeDone)

	state.mu.Unlock()

	if err != nil {
		return protocolUnprobed, nil, err
	}

	return selected, nil, nil
}

// probeFrom tries the transports at or after start and returns the first one the
// upstream accepts. Each probe gets a slice of the remaining request budget so a slow
// higher-version probe cannot starve the lower-version probes or the real request.
func (s *selector) probeFrom(ctx context.Context, server string, probeTimeout time.Duration, start protocol) (protocol, error) {
	available := 0

	for index := int(start); index < len(s.transports); index++ {
		if s.transports[index] != nil {
			available++
		}
	}

	if available == 0 {
		return protocolUnprobed, errors.New("no DoH transport available")
	}

	perProbe := probeTimeout

	if deadline, ok := ctx.Deadline(); ok {
		left := time.Until(deadline)
		if left <= 0 {
			return protocolUnprobed, context.DeadlineExceeded
		}

		budget := left / 2
		candidate := budget / time.Duration(available)
		if candidate < perProbe {
			perProbe = candidate
		}
	}

	if perProbe <= 0 {
		perProbe = time.Millisecond
	}

	var lastErr error

	for index := int(start); index < len(s.transports); index++ {
		transport := s.transports[index]
		if transport == nil {
			continue
		}

		probeCtx, cancel := context.WithTimeout(ctx, perProbe)

		err := transport.Probe(probeCtx, server)

		cancel()

		if err != nil {
			lastErr = err

			continue
		}

		return protocol(index), nil
	}

	if lastErr == nil {
		lastErr = errors.New("no DoH transport available")
	}

	return protocolUnprobed, lastErr
}

// cloneRequest returns a replayable copy of req.
func cloneRequest(req *http.Request) (*http.Request, error) {
	clone := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return clone, nil
	}

	if req.GetBody == nil {
		return nil, errors.New("request body cannot be replayed")
	}

	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}

	clone.Body = body

	return clone, nil
}

// close releases every plugin transport.
func (s *selector) close() error {
	var errs []error

	for _, transport := range s.transports {
		if transport == nil {
			continue
		}

		if err := transport.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
