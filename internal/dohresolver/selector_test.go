package dohresolver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type fakeTransport struct {
	probeErr     error
	roundTripErr error
	probes       int
	roundTrips   int
	closed       int
	lastBody     []byte
}

func (f *fakeTransport) Probe(context.Context, string) error {
	f.probes++

	return f.probeErr
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.roundTrips++

	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}

		f.lastBody = body
	}

	if f.roundTripErr != nil {
		return nil, f.roundTripErr
	}

	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func (f *fakeTransport) Close() error {
	f.closed++

	return nil
}

func newTestRequest(t *testing.T, body []byte) *http.Request {
	t.Helper()

	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://dns.example/dns-query", reader)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}

	return req
}

func TestSelector_ProbeOrder(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		probeErr [3]error
		want     protocol
	}{
		{
			name: "http3 wins",
			want: protocolHTTP3,
		},
		{
			name:     "http2 after http3 fails",
			probeErr: [3]error{errors.New("h3 unavailable"), nil, nil},
			want:     protocolHTTP2,
		},
		{
			name:     "http11 after http2 fails",
			probeErr: [3]error{errors.New("h3 unavailable"), errors.New("h2 unavailable"), nil},
			want:     protocolHTTP11,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transports := [3]*fakeTransport{
				{probeErr: tc.probeErr[0]},
				{probeErr: tc.probeErr[1]},
				{probeErr: tc.probeErr[2]},
			}

			sel := newSelector(transports[0], transports[1], transports[2])
			server := "https://dns.example/dns-query"
			req := newTestRequest(t, nil)

			if _, err := sel.do(req, server, time.Second); err != nil {
				t.Fatalf("do() error = %v", err)
			}

			if got := sel.state(server).selected; got != tc.want {
				t.Fatalf("selected = %d, want %d", got, tc.want)
			}

			probesAfterFirst := [3]int{transports[0].probes, transports[1].probes, transports[2].probes}

			if _, err := sel.do(req, server, time.Second); err != nil {
				t.Fatalf("second do() error = %v", err)
			}

			for i, transport := range transports {
				if transport.probes != probesAfterFirst[i] {
					t.Fatalf("transport %d re-probed: %d -> %d", i, probesAfterFirst[i], transport.probes)
				}
			}

			if transports[tc.want].roundTrips != 2 {
				t.Fatalf("selected transport round trips = %d, want 2", transports[tc.want].roundTrips)
			}
		})
	}
}

func TestSelector_FallsThroughOnRoundTripFailure(t *testing.T) {
	t.Parallel()

	h3 := &fakeTransport{roundTripErr: errors.New("h3 request failed")}
	h2 := &fakeTransport{}
	h11 := &fakeTransport{}

	sel := newSelector(h3, h2, h11)
	server := "https://dns.example/dns-query"

	if _, err := sel.do(newTestRequest(t, nil), server, time.Second); err != nil {
		t.Fatalf("do() error = %v", err)
	}

	if got := sel.state(server).selected; got != protocolHTTP2 {
		t.Fatalf("selected = %d, want HTTP/2", got)
	}

	if h3.roundTrips != 1 || h2.roundTrips != 1 || h11.roundTrips != 0 {
		t.Fatalf("round trips = (%d, %d, %d), want (1, 1, 0)", h3.roundTrips, h2.roundTrips, h11.roundTrips)
	}

	if h2.probes != 1 {
		t.Fatalf("HTTP/2 probes = %d, want 1", h2.probes)
	}
}

func TestSelector_ReplaysRequestBody(t *testing.T) {
	t.Parallel()

	body := []byte("dns-query-body")
	h3 := &fakeTransport{roundTripErr: errors.New("h3 request failed")}
	h2 := &fakeTransport{}

	sel := newSelector(h3, h2, &fakeTransport{})

	if _, err := sel.do(newTestRequest(t, body), "https://dns.example/dns-query", time.Second); err != nil {
		t.Fatalf("do() error = %v", err)
	}

	if !bytes.Equal(h2.lastBody, body) {
		t.Fatalf("HTTP/2 body = %q, want %q", h2.lastBody, body)
	}
}

func TestSelector_AllProbesFail(t *testing.T) {
	t.Parallel()

	transports := [3]*fakeTransport{
		{probeErr: errors.New("h3 unavailable")},
		{probeErr: errors.New("h2 unavailable")},
		{probeErr: errors.New("h11 unavailable")},
	}

	sel := newSelector(transports[0], transports[1], transports[2])
	server := "https://dns.example/dns-query"

	if _, err := sel.do(newTestRequest(t, nil), server, time.Second); err == nil {
		t.Fatal("do() error = nil, want a probe failure")
	}

	if got := sel.state(server).selected; got != protocolUnprobed {
		t.Fatalf("selected = %d, want unprobed", got)
	}

	if _, err := sel.do(newTestRequest(t, nil), server, time.Second); err == nil {
		t.Fatal("second do() error = nil, want a probe failure")
	}

	for i, transport := range transports {
		if transport.probes != 2 {
			t.Fatalf("transport %d probes = %d, want 2", i, transport.probes)
		}
	}
}

func TestSelector_Close(t *testing.T) {
	t.Parallel()

	h3 := &fakeTransport{}
	h2 := &fakeTransport{}
	h11 := &fakeTransport{}

	sel := newSelector(h3, h2, h11)

	if err := sel.close(); err != nil {
		t.Fatalf("close() error = %v", err)
	}

	if h3.closed != 1 || h2.closed != 1 || h11.closed != 1 {
		t.Fatalf("closed = (%d, %d, %d), want (1, 1, 1)", h3.closed, h2.closed, h11.closed)
	}
}
