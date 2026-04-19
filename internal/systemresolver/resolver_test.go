package systemresolver

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	t.Log("RFC 1035: System resolver creation")

	tests := []struct {
		name     string
		network  string
		expected string
	}{
		{
			name:     "empty network defaults to ip",
			network:  "",
			expected: "ip",
		},
		{
			name:     "ip network",
			network:  "ip",
			expected: "ip",
		},
		{
			name:     "ip4 network",
			network:  "ip4",
			expected: "ip4",
		},
		{
			name:     "ip6 network",
			network:  "ip6",
			expected: "ip6",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := New(Config{Network: tt.network})
			if r.network != tt.expected {
				t.Errorf("network = %v, want %v", r.network, tt.expected)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	t.Log("RFC 1035: Basic hostname resolution")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ips, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	if len(ips.A) == 0 && len(ips.AAAA) == 0 {
		t.Error("expected at least one IP address for localhost")
	}
}

func TestResolve_IPv4(t *testing.T) {
	t.Log("RFC 1035: IPv4 resolution")

	r := New(Config{Network: "ip4"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ips, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	for _, a := range ips.A {
		if a.Addr.To4() == nil {
			t.Error("expected IPv4 address")
		}
	}
}

func TestResolve_IPv6(t *testing.T) {
	t.Log("RFC 1035: IPv6 resolution")

	r := New(Config{Network: "ip6"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ips, resolveErr := r.Resolve(ctx, "localhost")
	if resolveErr != nil {
		t.Skipf("system resolver not available or no IPv6: %v", resolveErr)
	}

	for _, aaaa := range ips.AAAA {
		if aaaa.Addr.To16() == nil {
			t.Error("expected IPv6 address")
		}
	}
}

func TestResolve_Both(t *testing.T) {
	t.Log("RFC 1035: Dual-stack resolution")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	if len(result.A) == 0 && len(result.AAAA) == 0 {
		t.Error("expected at least one IP address")
	}
}

func TestResolve_TrailingDot(t *testing.T) {
	t.Log("RFC 1035: Trailing dot normalization")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result1, err1 := r.Resolve(ctx, "localhost.")
	if err1 != nil {
		t.Skipf("system resolver not available: %v", err1)
	}

	result2, err2 := r.Resolve(ctx, "localhost")
	if err2 != nil {
		t.Skipf("system resolver not available: %v", err2)
	}

	if len(result1.A) != len(result2.A) || len(result1.AAAA) != len(result2.AAAA) {
		t.Error("trailing dot should not affect resolution")
	}
}

func TestResolve_CaseInsensitive(t *testing.T) {
	t.Log("RFC 1035: Case insensitive hostname")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result1, err1 := r.Resolve(ctx, "LOCALHOST")
	if err1 != nil {
		t.Skipf("system resolver not available: %v", err1)
	}

	result2, err2 := r.Resolve(ctx, "localhost")
	if err2 != nil {
		t.Skipf("system resolver not available: %v", err2)
	}

	if len(result1.A) != len(result2.A) {
		t.Error("case should not affect resolution")
	}
}

func TestResolve_ContextCancel(t *testing.T) {
	t.Log("RFC 1035: Context cancellation")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := r.Resolve(ctx, "localhost")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestResolve_ContextDeadline(t *testing.T) {
	t.Log("RFC 1035: Context deadline")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithDeadline(context.Background(), time.Now())
	defer cancel()

	_, err := r.Resolve(ctx, "localhost")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestResolve_NonExistent(t *testing.T) {
	t.Log("RFC 1035: Non-existent domain")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.Resolve(ctx, "this-domain-definitely-does-not-exist-123456789.invalid")
	if err == nil {
		t.Error("expected error for non-existent domain")
	}
}

func TestResolve_ValidDomain(t *testing.T) {
	t.Log("RFC 1035: Valid domain resolution")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "example.com")
	if err != nil {
		t.Skipf("cannot resolve example.com: %v", err)
	}

	if len(result.A) == 0 && len(result.AAAA) == 0 {
		t.Error("expected at least one IP address for example.com")
	}
}

func TestClose(t *testing.T) {
	t.Log("RFC 1035: Close should not panic")

	r := New(Config{Network: "ip"})

	err := r.Close()
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestHealth(t *testing.T) {
	t.Log("RFC 1035: Health check")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := r.Health(ctx)
	if err != nil {
		t.Errorf("health check failed: %v", err)
	}
}

func TestHealth_ContextCancel(t *testing.T) {
	t.Log("RFC 1035: Health check with cancelled context")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := r.Health(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestRecordEntry_IPv4(t *testing.T) {
	t.Log("RFC 1035: RecordEntry with IPv4")

	entry := RecordEntry{
		Addr: net.ParseIP("192.168.1.1"),
		TTL:  300 * time.Second,
	}

	if entry.Addr == nil {
		t.Error("expected valid IPv4")
	}

	if entry.Addr.To4() == nil {
		t.Error("expected IPv4 address")
	}
}

func TestRecordEntry_IPv6(t *testing.T) {
	t.Log("RFC 1035: RecordEntry with IPv6")

	entry := RecordEntry{
		Addr: net.ParseIP("::1"),
		TTL:  300 * time.Second,
	}

	if entry.Addr == nil {
		t.Error("expected valid IPv6")
	}

	if entry.Addr.To16() == nil {
		t.Error("expected IPv6 address")
	}
}

func TestResult_Empty(t *testing.T) {
	t.Log("RFC 1035: Empty result")

	result := Result{}
	if len(result.A) != 0 || len(result.AAAA) != 0 || len(result.CNAMEs) != 0 {
		t.Error("expected empty result")
	}
}

func TestResolve_IPv4Only(t *testing.T) {
	t.Log("RFC 1035: IPv4-only resolution")

	r := New(Config{Network: "ip4"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	if len(result.AAAA) != 0 {
		t.Error("expected no AAAA records for ip4 network")
	}

	for _, a := range result.A {
		if a.Addr.To4() == nil {
			t.Error("expected only IPv4 addresses")
		}
	}
}

func TestResolve_IPv6Only(t *testing.T) {
	t.Log("RFC 1035: IPv6-only resolution")

	r := New(Config{Network: "ip6"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	if len(result.A) != 0 {
		t.Error("expected no A records for ip6 network")
	}

	for _, aaaa := range result.AAAA {
		if aaaa.Addr.To16() == nil {
			t.Error("expected only IPv6 addresses")
		}
	}
}

func TestResolve_PreferredOrder(t *testing.T) {
	t.Log("RFC 1035: Dual-stack returns both types")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	hasIPv4 := len(result.A) > 0
	hasIPv6 := len(result.AAAA) > 0

	t.Logf("IPv4: %v, IPv6: %v", hasIPv4, hasIPv6)

	if !hasIPv4 && !hasIPv6 {
		t.Error("expected at least one address type")
	}
}

func TestResolveTTL(t *testing.T) {
	t.Log("RFC 1035: TTL value in result")

	r := New(Config{Network: "ip"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := r.Resolve(ctx, "localhost")
	if err != nil {
		t.Skipf("system resolver not available: %v", err)
	}

	if len(result.A) > 0 && result.A[0].TTL != 0 {
		t.Logf("TTL value: %v", result.A[0].TTL)
	}
}

func TestDefaultTimeout(t *testing.T) {
	t.Log("RFC 1035: Default timeout constant")

	if DefaultTimeout != 2*time.Second {
		t.Errorf("DefaultTimeout = %v, want 2s", DefaultTimeout)
	}
}
