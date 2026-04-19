package resolver

import (
	"context"
	"errors"
	"testing"
)

// TestComposite_ResolveAfterClose covers F-57: Close makes the chain unusable instead of leaving a
// Resolve to keep calling transports that may already be closed.
func TestComposite_ResolveAfterClose(t *testing.T) {
	t.Parallel()

	c, err := New(Config{Resolvers: []Entry{{
		Name:    "mock",
		Factory: func() Resolver { return &mockResolver{} },
	}}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := c.Resolve(context.Background(), "example.com"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Resolve() after Close error = %v, want ErrClosed", err)
	}
}

// TestComposite_CloseIdempotent keeps a second Close from closing transports twice.
func TestComposite_CloseIdempotent(t *testing.T) {
	t.Parallel()

	closes := 0

	c, err := New(Config{Resolvers: []Entry{{
		Name: "mock",
		Factory: func() Resolver {
			return &mockResolver{closeFunc: func() error { closes++; return nil }}
		},
	}}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}

	if closes != 1 {
		t.Fatalf("transport Close called %d times, want 1", closes)
	}
}
