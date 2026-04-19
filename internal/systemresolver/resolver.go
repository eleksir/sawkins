package systemresolver

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

var (
	// ErrTimeout reports an expired resolution deadline.
	ErrTimeout = errors.New("timeout")
)

const (
	// DefaultTimeout is the default resolution timeout.
	DefaultTimeout = 2 * time.Second
)

type (
	// RecordEntry is one address record together with its TTL.
	RecordEntry struct {
		Addr net.IP
		TTL  time.Duration
	}

	// Result is the answer of one resolution.
	Result struct {
		A      []RecordEntry
		AAAA   []RecordEntry
		CNAMEs []string
	}

	// Config configures the system resolver.
	Config struct {
		Network string
		Timeout time.Duration
	}

	// Resolver resolves names through the standard library resolver.
	Resolver struct {
		network string
		timeout time.Duration
	}
)

// New builds a Resolver from cfg, applying defaults for unset values.
func New(cfg Config) *Resolver {
	network := cfg.Network
	if network == "" {
		network = "ip"
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	return &Resolver{
		network: network,
		timeout: timeout,
	}
}

// Timeout returns the effective per-query timeout.
func (r *Resolver) Timeout() time.Duration {
	return r.timeout
}

// Resolve returns the addresses for hostname using the configured network mode.
func (r *Resolver) Resolve(ctx context.Context, hostname string) (Result, error) {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))

	if r.network == "ip" {
		return r.resolveBoth(ctx, hostname)
	}

	return r.resolveSingle(ctx, hostname, r.network)
}

func (r *Resolver) resolveBoth(ctx context.Context, hostname string) (Result, error) {
	type ipResult struct {
		err     error
		entries []RecordEntry
	}

	ch := make(chan ipResult, 2)

	go func() {
		ipv4s, err := r.resolveIPs(ctx, hostname, "ip4")
		ch <- ipResult{entries: ipv4s, err: err}
	}()

	go func() {
		ipv6s, err := r.resolveIPs(ctx, hostname, "ip6")
		ch <- ipResult{entries: ipv6s, err: err}
	}()

	r1 := <-ch
	r2 := <-ch

	var ipv4s, ipv6s []RecordEntry

	if r1.err == nil {
		if isIPv4(r1.entries) {
			ipv4s = r1.entries
		} else {
			ipv6s = r1.entries
		}
	}

	if r2.err == nil {
		if isIPv4(r2.entries) {
			ipv4s = r2.entries
		} else {
			ipv6s = r2.entries
		}
	}

	if ipv4s == nil && ipv6s == nil {
		err := r1.err
		if err == nil {
			err = r2.err
		}

		return Result{}, err
	}

	return Result{
		A:    ipv4s,
		AAAA: ipv6s,
	}, nil
}

func isIPv4(entries []RecordEntry) bool {
	for _, e := range entries {
		if e.Addr.To4() != nil {
			return true
		}
	}

	return false
}

func (r *Resolver) resolveSingle(ctx context.Context, hostname, network string) (Result, error) {
	ips, err := r.resolveIPs(ctx, hostname, network)
	if err != nil {
		return Result{}, err
	}

	if network == "ip4" {
		return Result{A: ips}, nil
	}

	return Result{AAAA: ips}, nil
}

func (r *Resolver) resolveIPs(ctx context.Context, hostname, network string) ([]RecordEntry, error) {
	res := net.DefaultResolver

	dialCtx := ctx

	if r.timeout > 0 {
		var cancel context.CancelFunc

		dialCtx, cancel = context.WithTimeout(ctx, r.timeout)

		defer cancel()
	}

	ips, err := res.LookupIP(dialCtx, network, hostname)
	if err != nil {
		return nil, err
	}

	entries := make([]RecordEntry, len(ips))
	for i, ip := range ips {
		entries[i] = RecordEntry{
			Addr: ip,
			TTL:  0,
		}
	}

	return entries, nil
}

// Close releases the resolver. It has no resources to release.
func (r *Resolver) Close() error {
	return nil
}

// Health reports nil; the standard library resolver has no persistent connection.
func (r *Resolver) Health(ctx context.Context) error {
	res := net.DefaultResolver

	_, err := res.LookupIP(ctx, "ip", "localhost")
	if err != nil {
		return err
	}

	return nil
}
