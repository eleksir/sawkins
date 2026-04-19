// Package resolver provides a composite DNS resolver with fallback chain support.
package resolver

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"sawkins/internal/log"
)

var (
	// ErrAllResolversFailed is returned when every resolver in the chain failed.
	ErrAllResolversFailed = errors.New("all resolvers failed")
	// ErrNxDomain is returned for a nonexistent domain.
	ErrNxDomain = errors.New("NXDOMAIN")
	// ErrNoData is returned for a NOERROR response with no answer records (RFC 2308 NODATA).
	ErrNoData = errors.New("NODATA")
	// ErrServFail is returned when a server cannot answer the query.
	ErrServFail = errors.New("SERVFAIL")
	// ErrRefused is returned when a server refuses the query.
	ErrRefused = errors.New("REFUSED")
	// ErrTimeout is returned when the query deadline expires.
	ErrTimeout = errors.New("timeout")
	// ErrUnreachable is returned when no server address is reachable.
	ErrUnreachable = errors.New("server unreachable")
	// ErrTruncated is returned when a response carries the TC bit; the caller must not use it.
	ErrTruncated = errors.New("truncated response")
	// ErrClosed is returned by a resolver used after Close.
	ErrClosed = errors.New("resolver closed")
)

type (
	// Resolver is the contract every transport resolver satisfies.
	Resolver interface {
		Resolve(ctx context.Context, hostname string) (Result, error)
		Close() error
		Health(ctx context.Context) error
	}

	// RecordEntry is one address record together with its TTL.
	RecordEntry struct {
		Addr net.IP
		TTL  time.Duration
	}

	// Result is the merged answer of a resolution.
	Result struct {
		A      []RecordEntry
		AAAA   []RecordEntry
		CNAMEs []string
	}

	// NegativeTTLError carries the RFC 2308 negative-cache TTL attached to a negative answer.
	NegativeTTLError struct {
		Err error
		TTL time.Duration
	}

	// Entry declares one resolver in the fallback chain.
	Entry struct {
		Factory func() Resolver
		Name    string
	}

	// Config configures the fallback chain.
	Config struct {
		Resolvers []Entry
	}

	// Composite is a resolver that walks a fallback chain until one entry answers.
	Composite struct {
		resolversPtr atomic.Pointer[[]chainEntry]
		closed       atomic.Bool
		mu           sync.RWMutex // guards slice replacement in AddResolver and RemoveResolver.
	}

	chainEntry struct {
		resolv Resolver
		name   string
	}
)

// Error returns the wrapped negative-answer error.
func (e *NegativeTTLError) Error() string {
	return e.Err.Error()
}

// Unwrap exposes the wrapped negative-answer error to [errors.Is] and [errors.As].
func (e *NegativeTTLError) Unwrap() error {
	return e.Err
}

// New builds a Composite from the given chain configuration.
func New(cfg Config) (*Composite, error) {
	if len(cfg.Resolvers) == 0 {
		return nil, errors.New("at least one resolver is required")
	}

	cr := &Composite{}

	var resolvers []chainEntry

	for _, rc := range cfg.Resolvers {
		if rc.Factory == nil {
			continue
		}

		r := rc.Factory()
		if r == nil {
			continue
		}

		resolvers = append(resolvers, chainEntry{
			name:   rc.Name,
			resolv: r,
		})
	}

	if len(resolvers) == 0 {
		return nil, errors.New("no valid resolvers created")
	}

	// Store the slice atomically.
	cr.resolversPtr.Store(&resolvers)

	return cr, nil
}

// Resolve returns the first successful answer in the chain.
func (c *Composite) Resolve(ctx context.Context, hostname string) (Result, error) {
	if c.closed.Load() {
		return Result{}, ErrClosed
	}

	var resolvers []chainEntry

	if c.resolversPtr.Load() != nil {
		resolvers = *c.resolversPtr.Load()
	}

	if len(resolvers) == 1 {
		return resolvers[0].resolv.Resolve(ctx, hostname)
	}

	var lastErr error

	var lastResult Result

	for _, r := range resolvers {
		result, err := r.resolv.Resolve(ctx, hostname)
		if err == nil {
			return result, nil
		}

		lastErr = err

		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}

		if errors.Is(err, ErrNxDomain) || errors.Is(err, ErrNoData) {
			return Result{}, err
		}

		if isNonRetryable(err) {
			continue
		}

		lastResult = mergeResults(lastResult, result)
	}

	if lastResult.A != nil || lastResult.AAAA != nil || lastResult.CNAMEs != nil {
		return lastResult, nil
	}

	if lastErr != nil {
		return Result{}, lastErr
	}

	return Result{}, ErrAllResolversFailed
}

// Close closes every resolver in the chain. It is idempotent.
func (c *Composite) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}

	var errs []error

	resolvers := *c.resolversPtr.Load()

	for _, r := range resolvers {
		if err := r.resolv.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	return nil
}

// Health reports nil when at least one resolver in the chain is healthy.
func (c *Composite) Health(ctx context.Context) error {
	c.mu.RLock()

	var resolvers []chainEntry

	if c.resolversPtr.Load() != nil {
		resolvers = *c.resolversPtr.Load()
	}

	c.mu.RUnlock()

	if len(resolvers) == 0 {
		return errors.New("no resolvers configured")
	}

	var healthy, unhealthy int

	for _, r := range resolvers {
		if err := r.resolv.Health(ctx); err != nil {
			unhealthy++

			log.Warnf("resolver %s unhealthy: %v", r.name, err)
		} else {
			healthy++
		}
	}

	if healthy == 0 {
		return errors.New("all resolvers unhealthy")
	}

	return nil
}

// AddResolver appends a named resolver to the chain.
func (c *Composite) AddResolver(name string, r Resolver) {
	c.mu.Lock()
	defer c.mu.Unlock()

	resolvers := *c.resolversPtr.Load()

	next := make([]chainEntry, len(resolvers)+1)

	copy(next, resolvers)

	next[len(resolvers)] = chainEntry{
		name:   name,
		resolv: r,
	}

	c.resolversPtr.Store(&next)
}

// RemoveResolver drops the named resolver from the chain without closing it.
func (c *Composite) RemoveResolver(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	resolvers := *c.resolversPtr.Load()

	for i := range slices.Backward(resolvers) {
		if resolvers[i].name != name {
			continue
		}

		next := make([]chainEntry, 0, len(resolvers)-1)

		next = append(next, resolvers[:i]...)
		next = append(next, resolvers[i+1:]...)

		c.resolversPtr.Store(&next)

		return
	}
}

// ListResolvers returns the names of the resolvers in chain order.
func (c *Composite) ListResolvers() []string {
	c.mu.RLock()

	resolvers := *c.resolversPtr.Load()

	c.mu.RUnlock()

	names := make([]string, len(resolvers))
	for i, r := range resolvers {
		names[i] = r.name
	}

	return names
}

func isNonRetryable(err error) bool {
	if err == nil {
		return true
	}

	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return true
	case errors.Is(err, context.Canceled):
		return true
	case errors.Is(err, ErrNxDomain):
		return true
	case errors.Is(err, ErrRefused):
		return true
	case errors.Is(err, ErrServFail):
		return false
	}

	return false
}

func mergeResults(a, b Result) Result {
	if a.A == nil && b.A != nil {
		a.A = make([]RecordEntry, len(b.A))
		copy(a.A, b.A)
	} else if b.A != nil {
		a.A = append(a.A, b.A...)
	}

	if a.AAAA == nil && b.AAAA != nil {
		a.AAAA = make([]RecordEntry, len(b.AAAA))
		copy(a.AAAA, b.AAAA)
	} else if b.AAAA != nil {
		a.AAAA = append(a.AAAA, b.AAAA...)
	}

	if a.CNAMEs == nil && b.CNAMEs != nil {
		a.CNAMEs = make([]string, len(b.CNAMEs))
		copy(a.CNAMEs, b.CNAMEs)
	} else if b.CNAMEs != nil {
		a.CNAMEs = append(a.CNAMEs, b.CNAMEs...)
	}

	return a
}
