package dohresolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"sawkins/internal/resolver"
)

// closedLocalPort returns a loopback TCP port that nothing is listening on.
func closedLocalPort(t *testing.T) int {
	t.Helper()

	lc := &net.ListenConfig{}

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve local port: %v", err)
	}

	port := ln.Addr().(*net.TCPAddr).Port

	ln.Close()

	return port
}

// TestResolve_UnreachableKeepsCause reproduces F-130: a DoH transport error was replaced with the
// ErrUnreachable sentinel, so the operator could not see the underlying dial cause.
func TestResolve_UnreachableKeepsCause(t *testing.T) {
	port := closedLocalPort(t)

	r, err := New(Config{
		Servers:    []string{fmt.Sprintf("https://127.0.0.1:%d/dns-query", port)},
		Timeout:    500 * time.Millisecond,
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

	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error %q lost the dial cause", err)
	}
}
