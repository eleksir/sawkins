package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

type mockResolver struct {
	resolveFunc func(ctx context.Context, hostname string) (Result, error)
	closeFunc   func() error
	healthFunc  func(ctx context.Context) error
	mu          sync.Mutex
	closeCalled bool
}

func (m *mockResolver) Resolve(ctx context.Context, hostname string) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.resolveFunc != nil {
		return m.resolveFunc(ctx, hostname)
	}

	return Result{}, nil
}

func (m *mockResolver) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.closeCalled = true

	if m.closeFunc != nil {
		return m.closeFunc()
	}

	return nil
}

func (m *mockResolver) Health(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.healthFunc != nil {
		return m.healthFunc(ctx)
	}

	return nil
}

func TestNew(t *testing.T) {
	t.Log("RFC 1035: Composite resolver creation")

	tests := []struct {
		name        string
		resolvers   []Entry
		expectError bool
	}{
		{
			name:        "empty resolvers",
			resolvers:   []Entry{},
			expectError: true,
		},
		{
			name: "nil factory",
			resolvers: []Entry{
				{Name: "test", Factory: nil},
			},
			expectError: true,
		},
		{
			name: "nil factory returns nil",
			resolvers: []Entry{
				{
					Name: "test",
					Factory: func() Resolver {
						return nil
					},
				},
			},
			expectError: true,
		},
		{
			name: "single valid resolver",
			resolvers: []Entry{
				{
					Name: "test",
					Factory: func() Resolver {
						return &mockResolver{}
					},
				},
			},
			expectError: false,
		},
		{
			name: "multiple valid resolvers",
			resolvers: []Entry{
				{
					Name: "test1",
					Factory: func() Resolver {
						return &mockResolver{}
					},
				},
				{
					Name: "test2",
					Factory: func() Resolver {
						return &mockResolver{}
					},
				},
			},
			expectError: false,
		},
		{
			name: "mix of valid and invalid",
			resolvers: []Entry{
				{Name: "invalid1", Factory: nil},
				{
					Name: "valid1",
					Factory: func() Resolver {
						return &mockResolver{}
					},
				},
				{Name: "invalid2", Factory: nil},
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				Resolvers: tt.resolvers,
			}

			r, err := New(cfg)

			if tt.expectError {
				if err == nil {
					t.Error("expected error, got nil")
				}

				if r != nil {
					t.Error("expected nil resolver")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if r == nil {
				t.Fatal("expected resolver, got nil")
			}
		})
	}
}

func TestCompositeResolver_Resolve_Success(t *testing.T) {
	t.Log("RFC 1035: First successful resolver returns result")

	firstCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{
								A: []RecordEntry{
									{Addr: net.ParseIP("192.168.1.1"), TTL: 300 * time.Second},
								},
							}, nil
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							t.Error("second resolver should not be called")

							return Result{}, errors.New("should not be called")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled {
		t.Error("first resolver was not called")
	}

	if len(result.A) != 1 {
		t.Errorf("expected 1 A record, got %d", len(result.A))
	}

	if result.A[0].Addr.String() != "192.168.1.1" {
		t.Errorf("addr = %v, want 192.168.1.1", result.A[0].Addr)
	}
}

func TestCompositeResolver_Resolve_Fallback(t *testing.T) {
	t.Log("RFC 1035: Fallback to second resolver when first fails")

	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{}, errors.New("first resolver failed")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{
								AAAA: []RecordEntry{
									{Addr: net.ParseIP("::1"), TTL: 300 * time.Second},
								},
							}, nil
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled {
		t.Error("first resolver was not called")
	}

	if !secondCalled {
		t.Error("second resolver was not called")
	}

	if len(result.AAAA) != 1 {
		t.Errorf("expected 1 AAAA record, got %d", len(result.AAAA))
	}
}

func TestCompositeResolver_Resolve_AllFail(t *testing.T) {
	t.Log("RFC 1035: Return error when all resolvers fail")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("first failed")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("second failed")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(context.Background(), "example.com")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestCompositeResolver_Resolve_NXDOMAIN(t *testing.T) {
	t.Log("RFC 1035: NXDOMAIN is authoritative — chain stops, no fallback")

	var secondCalled bool

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, ErrNxDomain
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{A: []RecordEntry{
								{Addr: net.ParseIP("1.2.3.4"), TTL: 0},
							}}, nil
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(context.Background(), "nonexistent.example.com")
	if err == nil {
		t.Fatal("expected NXDOMAIN error, got nil")
	}

	if !errors.Is(err, ErrNxDomain) {
		t.Errorf("expected ErrNxDomain, got: %v", err)
	}

	if secondCalled {
		t.Error("second resolver should not be called after NXDOMAIN")
	}
}

func TestCompositeResolver_Resolve_REFUSED(t *testing.T) {
	t.Log("RFC 1035: REFUSED is non-retryable")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("REFUSED")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{A: []RecordEntry{
								{Addr: net.ParseIP("5.6.7.8"), TTL: 0},
							}}, nil
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.A) != 1 || result.A[0].Addr.String() != "5.6.7.8" {
		t.Error("expected fallback to second resolver")
	}
}

func TestCompositeResolver_Resolve_SERVFAIL(t *testing.T) {
	t.Log("RFC 1035: SERVFAIL is retryable (continues to next resolver)")

	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{}, errors.New("SERVFAIL")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{A: []RecordEntry{
								{Addr: net.ParseIP("9.10.11.12"), TTL: 0},
							}}, nil
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled || !secondCalled {
		t.Error("both resolvers should be called for SERVFAIL")
	}

	if len(result.A) != 1 || result.A[0].Addr.String() != "9.10.11.12" {
		t.Error("expected result from second resolver")
	}
}

func TestCompositeResolver_Resolve_PartialResults(t *testing.T) {
	t.Log("RFC 1035: Merge partial results when all resolvers fail with partial data")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{
								A: []RecordEntry{
									{Addr: net.ParseIP("192.168.1.1"), TTL: 300 * time.Second},
								},
							}, errors.New("SERVFAIL")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{
								AAAA: []RecordEntry{
									{Addr: net.ParseIP("::1"), TTL: 300 * time.Second},
								},
							}, errors.New("SERVFAIL")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.A) != 1 || len(result.AAAA) != 1 {
		t.Errorf("expected 1 A and 1 AAAA, got %d A and %d AAAA", len(result.A), len(result.AAAA))
	}
}

func TestCompositeResolver_Resolve_ContextCancel(t *testing.T) {
	t.Log("RFC 1035: Context cancellation stops resolution")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("first failed")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, context.Canceled
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = r.Resolve(ctx, "example.com")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestCompositeResolver_Resolve_ContextDeadline(t *testing.T) {
	t.Log("RFC 1035: Context deadline exceeded returns error")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, context.DeadlineExceeded
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(context.Background(), "example.com")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestCompositeResolver_Close(t *testing.T) {
	t.Log("RFC 1035: Close should close all resolvers")

	m1 := &mockResolver{}
	m2 := &mockResolver{}

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return m1
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return m2
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = r.Close()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !m1.closeCalled {
		t.Error("first resolver Close not called")
	}

	if !m2.closeCalled {
		t.Error("second resolver Close not called")
	}
}

func TestCompositeResolver_Close_Error(t *testing.T) {
	t.Log("RFC 1035: Close should return combined errors")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						closeFunc: func() error {
							return errors.New("close error 1")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						closeFunc: func() error {
							return errors.New("close error 2")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = r.Close()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestCompositeResolver_Health(t *testing.T) {
	t.Log("RFC 1035: Health check")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "healthy",
				Factory: func() Resolver {
					return &mockResolver{
						healthFunc: func(ctx context.Context) error {
							return nil
						},
					}
				},
			},
			{
				Name: "unhealthy",
				Factory: func() Resolver {
					return &mockResolver{
						healthFunc: func(ctx context.Context) error {
							return errors.New("unhealthy")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = r.Health(context.Background())
	if err != nil {
		t.Errorf("health should pass with at least one healthy resolver: %v", err)
	}
}

func TestCompositeResolver_Health_AllUnhealthy(t *testing.T) {
	t.Log("RFC 1035: Health fails when all resolvers unhealthy")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "unhealthy1",
				Factory: func() Resolver {
					return &mockResolver{
						healthFunc: func(ctx context.Context) error {
							return errors.New("unhealthy")
						},
					}
				},
			},
			{
				Name: "unhealthy2",
				Factory: func() Resolver {
					return &mockResolver{
						healthFunc: func(ctx context.Context) error {
							return errors.New("unhealthy")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	err = r.Health(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestCompositeResolver_Health_NoResolvers(t *testing.T) {
	t.Log("RFC 1035: Health fails with no resolvers")

	cr := &Composite{}

	err := cr.Health(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestCompositeResolver_AddResolver(t *testing.T) {
	t.Log("RFC 1035: AddResolver dynamically adds resolver")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("first failed")
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cr := r
	cr.AddResolver("second", &mockResolver{
		resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
			return Result{A: []RecordEntry{
				{Addr: net.ParseIP("1.2.3.4"), TTL: 0},
			}}, nil
		},
	})

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.A) != 1 {
		t.Error("expected result from second resolver")
	}
}

func TestCompositeResolver_RemoveResolver(t *testing.T) {
	t.Log("RFC 1035: RemoveResolver removes resolver without closing (close deferred to Close)")

	m1 := &mockResolver{}
	m2 := &mockResolver{}

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return m1
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return m2
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cr := r
	cr.RemoveResolver("first")

	if m1.closeCalled {
		t.Error("first resolver should NOT be closed when removed (deferred to Close)")
	}

	names := cr.ListResolvers()
	if len(names) != 1 || names[0] != "second" {
		t.Errorf("expected only 'second', got %v", names)
	}
}

func TestCompositeResolver_ListResolvers(t *testing.T) {
	t.Log("RFC 1035: ListResolvers returns all resolver names")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cr := r
	names := cr.ListResolvers()
	if len(names) != 2 {
		t.Errorf("expected 2 names, got %d", len(names))
	}

	if names[0] != "first" || names[1] != "second" {
		t.Errorf("unexpected names: %v", names)
	}
}

func TestCompositeResolver_SingleResolver(t *testing.T) {
	t.Log("RFC 1035: Optimize for single resolver")

	firstCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "only",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{A: []RecordEntry{
								{Addr: net.ParseIP("192.168.1.1"), TTL: 300 * time.Second},
							}}, nil
						},
					}
				},
			},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled {
		t.Error("resolver was not called")
	}

	if len(result.A) != 1 {
		t.Errorf("expected 1 A record, got %d", len(result.A))
	}
}

func TestMergeResults(t *testing.T) {
	t.Log("RFC 1035: Merge results from multiple resolvers")

	a := Result{
		A: []RecordEntry{
			{Addr: net.ParseIP("1.1.1.1"), TTL: 100},
		},
		AAAA: []RecordEntry{
			{Addr: net.ParseIP("::1"), TTL: 100},
		},
		CNAMEs: []string{"cname1.example.com"},
	}

	b := Result{
		A: []RecordEntry{
			{Addr: net.ParseIP("2.2.2.2"), TTL: 200},
		},
		AAAA: []RecordEntry{
			{Addr: net.ParseIP("::2"), TTL: 200},
		},
		CNAMEs: []string{"cname2.example.com"},
	}

	result := mergeResults(a, b)

	if len(result.A) != 2 {
		t.Errorf("expected 2 A records, got %d", len(result.A))
	}

	if len(result.AAAA) != 2 {
		t.Errorf("expected 2 AAAA records, got %d", len(result.AAAA))
	}

	if len(result.CNAMEs) != 2 {
		t.Errorf("expected 2 CNAMEs, got %d", len(result.CNAMEs))
	}
}

func TestMergeResults_Nil(t *testing.T) {
	t.Log("RFC 1035: Merge with nil values")

	a := Result{
		A: []RecordEntry{
			{Addr: net.ParseIP("1.1.1.1"), TTL: 100},
		},
	}

	b := Result{}

	result := mergeResults(a, b)

	if len(result.A) != 1 {
		t.Errorf("expected 1 A record, got %d", len(result.A))
	}
}

func TestIsNonRetryable(t *testing.T) {
	t.Log("RFC 1035: Error classification for retry logic")

	tests := []struct {
		err      error
		name     string
		expected bool
	}{
		{
			name:     "nil error",
			err:      nil,
			expected: true,
		},
		{
			name:     "context deadline",
			err:      context.DeadlineExceeded,
			expected: true,
		},
		{
			name:     "context canceled",
			err:      context.Canceled,
			expected: true,
		},
		{
			name:     "NXDOMAIN",
			err:      ErrNxDomain,
			expected: true,
		},
		{
			name:     "REFUSED",
			err:      ErrRefused,
			expected: true,
		},
		{
			name:     "SERVFAIL",
			err:      ErrServFail,
			expected: false,
		},
		{
			name:     "other error",
			err:      errors.New("connection refused"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isNonRetryable(tt.err)
			if result != tt.expected {
				t.Errorf("isNonRetryable(%v) = %v, want %v", tt.err, result, tt.expected)
			}
		})
	}
}

func TestCompositeResolver_ContextCancelStopsChain(t *testing.T) {
	t.Log("Context cancellation stops fallback chain immediately")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{}, errors.New("first error")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{A: []RecordEntry{
								{Addr: net.ParseIP("1.2.3.4"), TTL: 0},
							}}, nil
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(ctx, "example.com")

	if !firstCalled {
		t.Error("first resolver should be called")
	}

	if secondCalled {
		t.Error("second resolver should NOT be called after context cancellation")
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestCompositeResolver_ContextDeadlineExceeded_StopsChain(t *testing.T) {
	t.Log("DeadlineExceeded stops fallback chain immediately — same as Canceled")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "slow",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							<-ctx.Done()

							return Result{}, context.DeadlineExceeded
						},
					}
				},
			},
			{
				Name: "fast",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{}, context.DeadlineExceeded
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(ctx, "example.com")

	if !firstCalled {
		t.Error("first resolver should be called")
	}

	if secondCalled {
		t.Error("second resolver should NOT be called after DeadlineExceeded from context")
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected DeadlineExceeded, got %v", err)
	}
}

func TestCompositeResolver_ContextDeadlineExceeded_SecondResolverNotCalled(t *testing.T) {
	t.Log("DeadlineExceeded from context: stops immediately, second resolver not called")

	// Create a parent context with a deadline. When context is done, we stop.
	parentCtx, parentCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer parentCancel()

	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "slow",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							// Block until context is done
							<-ctx.Done()

							return Result{}, context.DeadlineExceeded
						},
					}
				},
			},
			{
				Name: "fast",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{A: []RecordEntry{
								{Addr: net.ParseIP("5.6.7.8"), TTL: 300},
							}}, nil
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(parentCtx, "example.com")

	if !firstCalled {
		t.Error("first resolver should be called")
	}

	if secondCalled {
		t.Error("second resolver should NOT be called when context is done")
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected DeadlineExceeded, got %v", err)
	}
}

func TestCompositeResolver_ParentTimeout_StopsChain(t *testing.T) {
	t.Log("Parent context with short timeout: stops after first resolver, does not try remaining")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	resolverCalls := 0

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "one",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							resolverCalls++

							<-ctx.Done()

							return Result{}, ctx.Err()
						},
					}
				},
			},
			{
				Name: "two",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							resolverCalls++

							<-ctx.Done()

							return Result{}, ctx.Err()
						},
					}
				},
			},
			{
				Name: "three",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							resolverCalls++

							<-ctx.Done()

							return Result{}, ctx.Err()
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(ctx, "example.com")

	if resolverCalls != 1 {
		t.Errorf("expected 1 resolver call (context timeout stops chain), got %d", resolverCalls)
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected DeadlineExceeded, got %v", err)
	}
}

func TestCompositeResolver_FallbackOnAnyError(t *testing.T) {
	t.Log("Fallback to next resolver works for any non-context error")

	ctx := context.Background()
	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "failing",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{}, errors.New("server unreachable")
						},
					}
				},
			},
			{
				Name: "success",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{
								A: []RecordEntry{
									{Addr: net.ParseIP("192.168.1.1"), TTL: 300},
								},
							}, nil
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled {
		t.Error("first resolver should be called")
	}

	if !secondCalled {
		t.Error("second resolver should be called")
	}

	if len(result.A) != 1 || result.A[0].Addr.String() != "192.168.1.1" {
		t.Error("expected result from second resolver")
	}
}

func TestCompositeResolver_ContextAlreadyExpired(t *testing.T) {
	t.Log("Context already expired before Resolve: stops after first resolver fails")

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	calls := 0

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "one",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							calls++

							if ctx.Err() != nil {
								return Result{}, ctx.Err()
							}

							return Result{}, errors.New("never reached")
						},
					}
				},
			},
			{
				Name: "two",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							calls++

							if ctx.Err() != nil {
								return Result{}, ctx.Err()
							}

							return Result{}, errors.New("never reached")
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(ctx, "example.com")

	if calls != 1 {
		t.Errorf("expected 1 resolver call (context already expired stops chain), got %d", calls)
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected DeadlineExceeded, got %v", err)
	}
}

func TestCompositeResolver_CancelDuringFirstResolver_StopsImmediately(t *testing.T) {
	t.Log("Cancel during first resolver execution: stops without trying remaining resolvers")

	ctx, cancel := context.WithCancel(context.Background())

	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "blocking",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							// Cancel while inside the resolver
							cancel()

							<-ctx.Done()

							return Result{}, ctx.Err()
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{}, nil
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(ctx, "example.com")

	if !firstCalled {
		t.Error("first resolver should be called")
	}

	if secondCalled {
		t.Error("second resolver should NOT be called after context cancel during resolve")
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestCompositeResolver_WrappedTimeoutError_Fallback(t *testing.T) {
	t.Log("Wrapped timeout error (like ErrServerUnreach) does not count as non-retryable")

	ctx := context.Background()
	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "timeout",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							// Simulate fmt.Errorf("%s: %w", server, ErrServerUnreach)
							return Result{}, fmt.Errorf("8.8.8.8:53: %w", errors.New("server unreachable"))
						},
					}
				},
			},
			{
				Name: "success",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{
								A: []RecordEntry{
									{Addr: net.ParseIP("10.0.0.1"), TTL: 300},
								},
							}, nil
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled || !secondCalled {
		t.Error("both resolvers should be called")
	}

	if len(result.A) != 1 || result.A[0].Addr.String() != "10.0.0.1" {
		t.Error("expected result from second resolver")
	}
}

func TestCompositeResolver_AllResolversFail_ReturnsLastError(t *testing.T) {
	t.Log("All resolvers fail: returns last error, not ErrAllResolversFailed")

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("resolver one timeout")
						},
					}
				},
			},
			{
				Name: "second",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							return Result{}, errors.New("resolver two unreachable")
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(context.Background(), "example.com")
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	if errors.Is(err, ErrAllResolversFailed) {
		t.Error("should return last resolver's error, not generic ErrAllResolversFailed")
	}

	if err.Error() != "resolver two unreachable" {
		t.Errorf("expected 'resolver two unreachable', got %v", err)
	}
}

func TestCompositeResolver_ContextCancelInLoop_StopsAtCancelCheck(t *testing.T) {
	t.Log("Cancel during iteration: stop at context check, do not call remaining resolvers")

	ctx, cancel := context.WithCancel(context.Background())

	calls := 0

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "first",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							calls++

							return Result{}, errors.New("first error")
						},
					}
				},
			},
			{
				Name: "cancel-trigger",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							calls++

							// Cancel on second call so the check catches it
							cancel()

							return Result{}, errors.New("not checked")
						},
					}
				},
			},
			{
				Name: "never-called",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							calls++

							return Result{}, errors.New("should not be called")
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err = r.Resolve(ctx, "example.com")

	if calls != 2 {
		t.Errorf("expected 2 resolver calls (first + cancel-trigger), got %d", calls)
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestCompositeResolver_DeadlineExceeded_NonRetryableContinues(t *testing.T) {
	t.Log("DeadlineExceeded is non-retryable: skips to next resolver")

	ctx := context.Background()
	firstCalled := false
	secondCalled := false

	r, err := New(Config{
		Resolvers: []Entry{
			{
				Name: "deadline",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							firstCalled = true

							return Result{}, context.DeadlineExceeded
						},
					}
				},
			},
			{
				Name: "success",
				Factory: func() Resolver {
					return &mockResolver{
						resolveFunc: func(ctx context.Context, hostname string) (Result, error) {
							secondCalled = true

							return Result{
								A: []RecordEntry{
									{Addr: net.ParseIP("9.9.9.9"), TTL: 300},
								},
							}, nil
						},
					}
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !firstCalled || !secondCalled {
		t.Error("both resolvers should be called")
	}

	if len(result.A) != 1 || result.A[0].Addr.String() != "9.9.9.9" {
		t.Error("expected result from second resolver")
	}
}
