# Sawkins

A high-performance SOCKS5 proxy server with built-in DNS resolution.

Apart from it is ai-slop, server itself well synthetically-tested and works well in lab conditions. In particular it
was tested to fully comply RFC.

## What is Sawkins?

Sawkins is a SOCKS5 proxy server that fully implements RFC 1928 and plus have DNS reolver with dns-cache that supports
system resolver, plain dns-servers, dns-over-http, dns-over-tls and dns-over-quic protocols for name resolution.

```
Client → Sawkins → Internet
```

Your DNS queries go through Sawkins to configured DNS resolvers, not your default network DNS (but system resolver can
be one of resolver methods).

## Quick Start

```bash
# Build
make build

# Run with config file
./sawkins -c /etc/sawkins.json
```

Minimal config:

```json
{
  "listen": "0.0.0.0",
  "port": 1080
}
```

Advanced config with DNS:

```json
{
  "listen": "0.0.0.0",
  "port": 1080,
  "bind_timeout": 60,
  "resolve_timeout": 5,
  "dns_max_retries": 3,
  "resolver_order": ["doh", "dot", "dns"],
  "doh_resolvers": ["https://cloudflare-dns.com/dns-query"],
  "dot_resolvers": ["1.1.1.1:853"],
  "dns_resolvers": ["1.1.1.1"],
  "enable_keepalive": true,
  "keepalive_interval": 30
}
```

## Features

### SOCKS5 (RFC 1928)

- CONNECT command - proxy TCP connections
- BIND command - for FTP active mode
- UDP ASSOCIATE - relay UDP datagrams
- Username/password auth (RFC 1929)
- Client IP verification
- IPv4 and IPv6 with configurable address family control

### DNS Resolution

Five resolver types in fallback chain:

| Resolver | Protocol | Default Port |
|---------|----------|------|
| doh | DNS-over-HTTPS | 443 |
| dot | DNS-over-TLS | 853 |
| doq | DNS-over-QUIC | 853 |
| dns | UDP/TCP | 53 |
| system | stdlib | - |

Order is configurable:

```json
{
  "resolver_order": ["doh", "dot", "doq", "dns", "system"]
}
```

## Reliability Enhancements

### TCP KeepAlive

Prevents connections from timing out due to NAT or intermediate firewalls during idle periods.

```json
{
  "enable_keepalive": true,
  "keepalive_interval": 30
}
```

| Option | Default | Description |
|--------|---------|-------------|
| `enable_keepalive` | false | Enable TCP KeepAlive on relay connections |
| `keepalive_interval` | 30 | Seconds between keepalive probes (0 uses the 30 s default) |

## IP Address Family Control

Three orthogonal options give fine-grained control over IPv4/IPv6 behavior:

| Option | Default | Description |
|--------|---------|-------------|
| `ip_resolve` | `ipv4-first` | Controls DNS resolution result ordering/filtering |
| `ip_dns` | `mixed` | Controls DNS server address family selection |
| `ip_mode` | `ipv4-first` | Controls server-level addressing (listen, dial, ATYP validation) |

### ip_resolve — DNS Result Ordering

| Value | Behavior |
|-------|----------|
| `ipv4` | Only return IPv4 addresses |
| `ipv6` | Only return IPv6 addresses |
| `ipv4-first` | Return both families, IPv4 first |
| `ipv6-first` | Return both families, IPv6 first |

### ip_dns — DNS Server Selection

| Value | Behavior |
|-------|----------|
| `ipv4` | Only use IPv4 DNS server addresses |
| `ipv6` | Only use IPv6 DNS server addresses |
| `mixed` | Use any available, round-robin |

Filters DNS server addresses (e.g., `dns_resolvers`, `dot_resolvers`) at startup. Hostname-based servers are passed through.

### ip_mode — Server Addressing

| Value | Behavior |
|-------|----------|
| `ipv4` | IPv4 only — rejects IPv6 requests, dials `tcp4`/`udp4` |
| `ipv6` | IPv6 only — rejects IPv4 requests, dials `tcp6`/`udp6` |
| `ipv4-first` | Both families; behaves like `mixed` (plain `tcp`/`udp`, both ATYP accepted) |
| `ipv6-first` | Both families; behaves like `mixed` (plain `tcp`/`udp`, both ATYP accepted) |
| `mixed` | Both families, no preference (plain `tcp`/`udp`) |

A wildcard listen address auto-corrects on family mismatch (e.g., `ip_mode=ipv6` with `listen=0.0.0.0` switches to `[::]`). A specific address or a hostname is kept as configured, so an incompatible combination fails to bind instead of silently listening on all interfaces.

```json
{
  "ip_resolve": "ipv4-first",
  "ip_dns": "mixed",
  "ip_mode": "ipv4-first"
}
```

### Other Reliability Features

- **TCP_NODELAY** — Enabled by default for immediate sends
- **Connection timeouts** — Configurable via `connect_timeout`
- **Idle timeout** — Close idle connections after N seconds
- **Max connections limit** — Prevent resource exhaustion
- **DNS retry** — Automatic retries with configurable attempts

## Configuration

| Option | Default | Description |
|--------|---------|-------------|
| listen | 0.0.0.0 | Listen address |
| port | 1080 | Listen port |
| ip_resolve | ipv4-first | DNS result filtering (ipv4, ipv6, ipv4-first, ipv6-first) |
| ip_dns | mixed | DNS server family selection (ipv4, ipv6, mixed) |
| ip_mode | ipv4-first | Server addressing mode (ipv4, ipv6, ipv4-first, ipv6-first, mixed) |
| username | - | Auth username |
| password | - | Auth password |
| resolver_order | [doh,dot,doq,dns,system] | DNS fallback order |
| doh_resolvers | [] | DoH server URLs |
| dot_resolvers | [] | DoT server addresses |
| doq_resolvers | [] | DoQ server addresses |
| dns_resolvers | [] | UDP DNS servers |
| use_system_dns | false | Add the system resolver to the fallback chain (independent of `resolver_order`) |
| strict_privacy | false | Exclude cleartext DNS resolvers (`dns`, `system`); requires at least one of `doh`, `dot`, `doq` |
| spki_pins | [] | Base64-encoded SHA-256 SPKI pins for DoT/DoQ server certificates |
| dns_debug | false | Log DNS resolution decisions, cache hits, and filter results |
| resolve_timeout | 2 | DNS timeout in seconds (1-30) |
| dns_max_retries | 2 | DNS retry attempts (0-5). Applied by the server retry loop **and** by each transport, so the worst case is attempts x resolvers x attempts |
| connect_timeout | 10 | TCP connect timeout (1-300) |
| bind_timeout | 60 | BIND command timeout (1-300) |
| idle_timeout | 900 | Close idle after seconds (1-3600) |
| drain_timeout | 30 | Seconds to drain active connections on shutdown or listener rebind (capped at 120) |
| relay_buffer_size | 128 | Relay buffer size in KB (1-1024) |
| fragment_workers | 2 | UDP fragment workers per association (1-256) |
| forward_workers | 64 | UDP forward workers per association (1-256) |
| fragment_queue_depth | 4096 | UDP fragment queue depth (1-65536) |
| forward_queue_depth | 1024 | UDP forward queue depth (1-65536) |
| max_connections | 0 | Max connections (0=unlimited) |
| backlog | 128 | TCP listen backlog (advisory; not applied by Go) |
| cache_records_per_shard | 10000 | Total DNS cache records (split across shards, 1-1000000) |
| cache_shards_amount | 16 | Number of DNS cache shards (1-256) |
| cache_min_ttl | 60 | Minimum cache TTL |
| cache_max_ttl | 3600 | Maximum cache TTL |
| cache_neg_ttl | 60 | Negative-answer cache TTL |
| allow_ips | [] | Allowed CIDRs |
| deny_ips | [] | Denied CIDRs |

### Reloading configuration

| Signal | Effect |
|--------|--------|
| `SIGHUP` | Reload the config file. The new configuration is applied only when the server accepts it; on failure the previous listener, ACL, DNS resolver, and log destination stay active and the error is logged. Resolver settings, ACL, limits, `resolve_timeout`, `dns_max_retries`, and `loglevel` take effect immediately. A reload that keeps the listen address does not reset established tunnels. A changed `log` path is opened before the previous writer is closed. A changed listen address rebinds the listener and drains existing connections within `drain_timeout`. |
| `SIGUSR1` | Reopen the current log file, for external log rotation. |
| `SIGINT`, `SIGTERM` | Graceful shutdown: stop accepting, drain connections within `drain_timeout`, then exit. |

## ACL Examples

Allow local networks:

```json
{
  "allow_ips": ["192.168.0.0/16", "10.0.0.0/8"],
  "deny_ips": [],
  "acl_default": "allow"
}
```

Block specific IP:

```json
{
  "allow_ips": [],
  "deny_ips": ["192.168.1.100/32"],
  "acl_default": "allow"
}
```

IPv6:

```json
{
  "allow_ips": ["2001:db8::/32"],
  "acl_default": "deny"
}
```

A non-empty `allow_ips` list is a whitelist: only matching addresses are admitted, regardless of
`acl_default`. A `deny_ips` match always wins; `acl_default` applies when no `allow_ips` are
configured (and to an unparsable peer address).

## Log Levels

- `debug` - Everything, very noisy
- `info` - Connection events (default)
- `warn` - Problems that don't stop service
- `error` - Failures only

```json
{
  "log": "/var/log/sawkins.log",
  "loglevel": "info"
}
```

## IPv6

Fully supported in SOCKS5 protocol and DNS. Use the IP address family options to control behavior:

```json
{
  "ip_resolve": "ipv6-first",
  "ip_dns": "mixed",
  "ip_mode": "ipv6-first",
  "listen": "::",
  "dns_resolvers": ["2001:4860:4860::8888"],
  "allow_ips": ["2001:db8::/32", "fe80::/10"]
}
```

For IPv6-only operation:
```json
{
  "ip_resolve": "ipv6",
  "ip_dns": "ipv6",
  "ip_mode": "ipv6",
  "listen": "::"
}
```

## DNS Resolution

DNS resolution happens automatically for domain names. Sawkins tries multiple resolver types in order.

```json
{
  "resolver_order": ["doh", "dot", "doq", "dns", "system"],
  "doh_resolvers": ["https://cloudflare-dns.com/dns-query"],
  "resolve_timeout": 5,
  "dns_max_retries": 2
}
```

For slow networks, increase `resolve_timeout` (seconds). The retry attempts apply to domain name resolution only.

## Performance

The relay uses write-through pattern:

```
[read] → [write] → [read] → [write]
```

- 128 KiB relay buffers by default (tunable via `relay_buffer_size`)
- TCP_NODELAY for immediate sends
- No artificial delays

## Build & Test

```bash
make build
go test ./...
golangci-lint run
```

## Not Included

GSSAPI authentication (RFC 1961) - rarely used in practice.
