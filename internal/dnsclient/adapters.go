package dnsclient

import (
	"context"
	"net"
	"time"

	"sawkins/internal/dnsresolver"
	"sawkins/internal/dohresolver"
	"sawkins/internal/doqresolver"
	"sawkins/internal/dotresolver"
	"sawkins/internal/systemresolver"
)

type (
	// RecordEntry is one address record together with its TTL.
	RecordEntry struct {
		Addr net.IP
		TTL  time.Duration
	}

	// LookupResult is a transport-independent DNS answer.
	LookupResult struct {
		A      []RecordEntry
		AAAA   []RecordEntry
		CNAMEs []string
	}

	// ResolverAdapter adapts one transport resolver to LookupResult.
	ResolverAdapter interface {
		Resolve(ctx context.Context, hostname string) (LookupResult, error)
		Close() error
		Health(ctx context.Context) error
	}

	dohAdapter struct {
		r *dohresolver.Resolver
	}

	dotAdapter struct {
		r *dotresolver.Resolver
	}

	doqAdapter struct {
		r *doqresolver.Resolver
	}

	dnsAdapter struct {
		r *dnsresolver.Resolver
	}

	systemAdapter struct {
		r *systemresolver.Resolver
	}
)

func newDoHAdapter(servers []string, timeout time.Duration, maxRetries int) (*dohAdapter, error) {
	r, err := dohresolver.New(dohresolver.Config{
		Servers:    servers,
		Timeout:    timeout,
		MaxRetries: maxRetries,
	})
	if err != nil {
		return nil, err
	}

	return &dohAdapter{r: r}, nil
}

func (a *dohAdapter) Resolve(ctx context.Context, hostname string) (LookupResult, error) {
	result, err := a.r.Resolve(ctx, hostname)
	if err != nil {
		return LookupResult{}, err
	}

	return toLookupResultDoH(result), nil
}

func (a *dohAdapter) Close() error {
	return a.r.Close()
}

func (a *dohAdapter) Health(ctx context.Context) error {
	return a.r.Health(ctx)
}

func newDoTAdapter(servers []string, timeout time.Duration, maxRetries int, spkiPins []string) (*dotAdapter, error) {
	r, err := dotresolver.New(dotresolver.Config{
		Servers:    servers,
		SPKIPins:   spkiPins,
		Timeout:    timeout,
		MaxRetries: maxRetries,
	})
	if err != nil {
		return nil, err
	}

	return &dotAdapter{r: r}, nil
}

func (a *dotAdapter) Resolve(ctx context.Context, hostname string) (LookupResult, error) {
	result, err := a.r.Resolve(ctx, hostname)
	if err != nil {
		return LookupResult{}, err
	}

	return toLookupResultDoT(result), nil
}

func (a *dotAdapter) Close() error {
	return a.r.Close()
}

func (a *dotAdapter) Health(ctx context.Context) error {
	return a.r.Health(ctx)
}

func newDoQAdapter(servers []string, timeout time.Duration, maxRetries int, spkiPins []string) (*doqAdapter, error) {
	r, err := doqresolver.New(doqresolver.Config{
		Servers:    servers,
		SPKIPins:   spkiPins,
		Timeout:    timeout,
		MaxRetries: maxRetries,
	})
	if err != nil {
		return nil, err
	}

	return &doqAdapter{r: r}, nil
}

func (a *doqAdapter) Resolve(ctx context.Context, hostname string) (LookupResult, error) {
	result, err := a.r.Resolve(ctx, hostname)
	if err != nil {
		return LookupResult{}, err
	}

	return toLookupResultDoQ(result), nil
}

func (a *doqAdapter) Close() error {
	return a.r.Close()
}

func (a *doqAdapter) Health(ctx context.Context) error {
	return a.r.Health(ctx)
}

func newDNSAdapter(servers []string, timeout time.Duration, maxRetries int) (*dnsAdapter, error) {
	r, err := dnsresolver.New(dnsresolver.Config{
		Servers:    servers,
		Timeout:    timeout,
		MaxRetries: maxRetries,
	})
	if err != nil {
		return nil, err
	}

	return &dnsAdapter{r: r}, nil
}

func (a *dnsAdapter) Resolve(ctx context.Context, hostname string) (LookupResult, error) {
	result, err := a.r.Resolve(ctx, hostname)
	if err != nil {
		return LookupResult{}, err
	}

	return toLookupResultDNS(result), nil
}

func (a *dnsAdapter) Close() error {
	return a.r.Close()
}

func (a *dnsAdapter) Health(ctx context.Context) error {
	return a.r.Health(ctx)
}

func newSystemAdapter(network string, timeout time.Duration) (*systemAdapter, error) {
	r := systemresolver.New(systemresolver.Config{
		Network: network,
		Timeout: timeout,
	})

	return &systemAdapter{r: r}, nil
}

func (a *systemAdapter) Resolve(ctx context.Context, hostname string) (LookupResult, error) {
	result, err := a.r.Resolve(ctx, hostname)
	if err != nil {
		return LookupResult{}, err
	}

	return toLookupResultSystem(result), nil
}

func (a *systemAdapter) Close() error {
	return a.r.Close()
}

func (a *systemAdapter) Health(ctx context.Context) error {
	return a.r.Health(ctx)
}

func toLookupResultDoH(r dohresolver.Result) LookupResult {
	return LookupResult{
		A:      convertEntriesDoH(r.A),
		AAAA:   convertEntriesDoH(r.AAAA),
		CNAMEs: r.CNAMEs,
	}
}

func toLookupResultDoT(r dotresolver.Result) LookupResult {
	return LookupResult{
		A:      convertEntriesDot(r.A),
		AAAA:   convertEntriesDot(r.AAAA),
		CNAMEs: r.CNAMEs,
	}
}

func toLookupResultDoQ(r doqresolver.Result) LookupResult {
	return LookupResult{
		A:      convertEntriesDoQ(r.A),
		AAAA:   convertEntriesDoQ(r.AAAA),
		CNAMEs: r.CNAMEs,
	}
}

func toLookupResultDNS(r dnsresolver.Result) LookupResult {
	return LookupResult{
		A:      convertEntriesDNS(r.A),
		AAAA:   convertEntriesDNS(r.AAAA),
		CNAMEs: r.CNAMEs,
	}
}

func toLookupResultSystem(r systemresolver.Result) LookupResult {
	return LookupResult{
		A:      convertEntriesSystem(r.A),
		AAAA:   convertEntriesSystem(r.AAAA),
		CNAMEs: r.CNAMEs,
	}
}

func convertEntriesDoH(entries []dohresolver.RecordEntry) []RecordEntry {
	if len(entries) == 0 {
		return nil
	}

	result := make([]RecordEntry, len(entries))
	for i, e := range entries {
		result[i] = RecordEntry{Addr: e.Addr, TTL: e.TTL}
	}

	return result
}

func convertEntriesDot(entries []dotresolver.RecordEntry) []RecordEntry {
	if len(entries) == 0 {
		return nil
	}

	result := make([]RecordEntry, len(entries))
	for i, e := range entries {
		result[i] = RecordEntry{Addr: e.Addr, TTL: e.TTL}
	}

	return result
}

func convertEntriesDoQ(entries []doqresolver.RecordEntry) []RecordEntry {
	if len(entries) == 0 {
		return nil
	}

	result := make([]RecordEntry, len(entries))
	for i, e := range entries {
		result[i] = RecordEntry{Addr: e.Addr, TTL: e.TTL}
	}

	return result
}

func convertEntriesDNS(entries []dnsresolver.RecordEntry) []RecordEntry {
	if len(entries) == 0 {
		return nil
	}

	result := make([]RecordEntry, len(entries))
	for i, e := range entries {
		result[i] = RecordEntry{Addr: e.Addr, TTL: e.TTL}
	}

	return result
}

func convertEntriesSystem(entries []systemresolver.RecordEntry) []RecordEntry {
	if len(entries) == 0 {
		return nil
	}

	result := make([]RecordEntry, len(entries))
	for i, e := range entries {
		result[i] = RecordEntry{Addr: e.Addr, TTL: e.TTL}
	}

	return result
}

func serverModeToNetwork(mode ServerMode) string {
	switch mode {
	case ServerIPv4:
		return "ip4"
	case ServerIPv6:
		return "ip6"
	case ServerIPv4First, ServerIPv6First, ServerMixed:
		return "ip"
	default:
		return "ip"
	}
}
