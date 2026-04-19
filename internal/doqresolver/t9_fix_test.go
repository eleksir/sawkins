package doqresolver

import (
	"testing"

	"github.com/quic-go/quic-go"
)

func TestNew_RejectsPort53(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{Servers: []string{"dns.example:53"}}); err == nil {
		t.Fatal("expected an error for an explicit port 53")
	}
}

func TestNew_AllowsAlternatePort(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{Servers: []string{"dns.example:8853"}}); err != nil {
		t.Fatalf("unexpected error for an alternate port: %v", err)
	}
}

func TestNew_NoFirstServerServerName(t *testing.T) {
	t.Parallel()

	r, err := New(Config{Servers: []string{"one.example", "two.example"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if r.tlsConfig.ServerName != "" {
		t.Fatalf("ServerName = %q, want empty so quic-go derives it per dialed server", r.tlsConfig.ServerName)
	}
}

func TestDoQErrorCode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		code quic.ApplicationErrorCode
		want quic.ApplicationErrorCode
	}{
		{doqProtocolError, doqProtocolError},
		{doqErrorReserved, doqErrorReserved},
		{0x99, doqUnspecifiedError},
	}

	for _, tc := range cases {
		err := &quic.ApplicationError{ErrorCode: tc.code}
		if got := doqErrorCode(err); got != tc.want {
			t.Errorf("doqErrorCode(%#x) = %#x, want %#x", tc.code, got, tc.want)
		}
	}
}

func TestNextServer_SkipsCooledServer(t *testing.T) {
	t.Parallel()

	r, err := New(Config{Servers: []string{"one.example", "two.example"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r.markServerFailed(0)

	if got := r.nextServer(); got != 1 {
		t.Errorf("nextServer() = %d, want 1 (server 0 is cooling down)", got)
	}
}

func TestNextServer_AllCooledFallsBack(t *testing.T) {
	t.Parallel()

	r, err := New(Config{Servers: []string{"one.example", "two.example"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r.markServerFailed(0)
	r.markServerFailed(1)

	if got := r.nextServer(); got < 0 || got > 1 {
		t.Errorf("nextServer() = %d, want a round-robin server", got)
	}
}

func TestMarkServerHealthy_ClearsCooldown(t *testing.T) {
	t.Parallel()

	r, err := New(Config{Servers: []string{"one.example"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r.markServerFailed(0)
	r.markServerHealthy(0)

	if got := r.nextServer(); got != 0 {
		t.Errorf("nextServer() = %d, want 0 after the cooldown was cleared", got)
	}
}
