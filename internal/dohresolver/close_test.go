package dohresolver

import (
	"net/http"
	"testing"
)

// closeIdleTransport records whether CloseIdleConnections was called. http.Client delegates to it.
type closeIdleTransport struct {
	closed bool
}

func (t *closeIdleTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrHandlerTimeout
}

func (t *closeIdleTransport) CloseIdleConnections() {
	t.closed = true
}

// TestClose_ClosesIdleConnections covers F-56: Close documents that it releases idle HTTP
// connections, so a resolver reload does not keep keep-alive sockets alive.
func TestClose_ClosesIdleConnections(t *testing.T) {
	t.Parallel()

	transport := &closeIdleTransport{}

	r, err := New(Config{
		Servers:    []string{"https://dns.example/dns-query"},
		HTTPClient: &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if !transport.closed {
		t.Fatal("Close() did not call CloseIdleConnections")
	}
}
