package doqresolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"sawkins/internal/resolver"
)

// closedLocalUDPPort returns a loopback UDP port that nothing is listening on.
func closedLocalUDPPort(t *testing.T) int {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve local UDP port: %v", err)
	}

	port := conn.LocalAddr().(*net.UDPAddr).Port

	conn.Close()

	return port
}

// TestResolve_UnreachableKeepsCause reproduces F-130: a DoQ dial error was replaced with the
// ErrUnreachable sentinel, so the operator could not see the underlying cause.
func TestResolve_UnreachableKeepsCause(t *testing.T) {
	port := closedLocalUDPPort(t)

	r, err := New(Config{
		Servers:    []string{fmt.Sprintf("127.0.0.1:%d", port)},
		Timeout:    150 * time.Millisecond,
		MaxRetries: 1,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	_, err = r.Resolve(context.Background(), "example.com")
	if err == nil {
		t.Fatal("Resolve() = nil, want an unreachable error")
	}

	if !errors.Is(err, resolver.ErrUnreachable) {
		t.Fatalf("error %v does not wrap ErrUnreachable", err)
	}

	causes := unwrapAll(err)
	found := false

	for _, cause := range causes {
		if cause != nil && !errors.Is(cause, resolver.ErrUnreachable) {
			found = true
		}
	}

	if !found {
		t.Fatalf("error %q carries no cause besides ErrUnreachable", err)
	}
}

// unwrapAll returns the error chain of err, including a multi-error returned by fmt %w chains.
func unwrapAll(err error) []error {
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		return multi.Unwrap()
	}

	if wrapped := errors.Unwrap(err); wrapped != nil {
		return []error{wrapped}
	}

	return nil
}
