# Target profile T1 — Sawkins implementation

This profile maps the SPEC to the Go implementation. It is a **target** artifact: it records how the
implementation is organized and what the later validation session must exercise. It is not a source
of rules. If the implementation and a card disagree, the card wins.

## 1. Target model

| Field | Value |
|---|---|
| Deliverable | implementation validation target (not a port) |
| Language | Go 1.26.0 (`go.mod`) |
| Runtime | darwin/linux, `CGO_ENABLED=0` builds |
| Roles | SOCKS5 server; DNS client/resolver; HTTP proxy server (CONNECT, Extended CONNECT, CONNECT-UDP, CONNECT-UDP-BIND) |
| Ownership | one goroutine per accepted SOCKS5 connection; per-UDP-association fragment/forward workers; one HTTP/2 or HTTP/3 connection per client; one goroutine per HTTP request stream; per-Context-ID datagram routing; one resolver object per configured transport; sharded DNS cache |
| Concurrency | goroutines + channels; cache shards guarded by mutexes; no shared request context |
| Resources | relay buffer 128 KiB default; connect timeout 10 s; resolve timeout 2 s default; idle timeout 900 s default; cache 10 000 records across 16 shards; one UDP socket per CONNECT-UDP request stream; one bound UDP socket set per CONNECT-UDP-BIND request |
| Compatibility | RFC wire formats and transport framing; no implementation-defined extension is required by the SPEC |

Target-only constraints (not source rules):

- No code changes are made by this extraction. Validation may produce defects for a later fix
  session.
- The implementation may choose any internal API; only the wire-observable behavior is in scope.
- The target may be non-conforming; that is a validation result, not a change to the SPEC.

## 2. Component map

| Component | Package / file | Primary functions | Requirement groups |
|---|---|---|---|
| `proxy/negotiate` | `internal/sawkins/server.go`, `consts.go` | `handleNegotiation`, `authenticate`, method constants | S5-001..S5-011, SA-001..SA-006 |
| `proxy/request` | `internal/sawkins/server.go` | `handleRequest`, request parsing | S5-012..S5-018, S5-021 |
| `proxy/reply` | `internal/sawkins/server.go` | `sendReply`, `sendReplyWithClose`, `atypFromAddr` | S5-019..S5-024 |
| `proxy/relay` | `internal/sawkins/server.go` | `relay` | S5-034 |
| `proxy/udp` | `internal/sawkins/server.go` | `handleUDPAssociate`, `handleFragment`, `cleanupExpiredFragments`, `buildForwardRequest`, `processForwardRequest` | S5-025..S5-033 |
| `dns/wire` | `internal/dnswire` | `BuildQuery`, `ParseDomainName`, `ParseDNSResponseFull`, `ParseOPTRecord`, `Parse*Record` | R1035-*, R2181-*, R3596-*, R6891-*, R5001-*, R7871-*, R7873-*, R7314-*, R7830-*, R2782-*, R3403-*, R8659-*, R9460-*, R4034-*, R4035-* |
| `dns/resolver` | `internal/dnsclient`, `internal/resolver` | `New`, `Resolve`, `filterIPs`, composite fallback | R1035-020, R1035-035, R1035-037, R1035-038, R1034-001, R2181-001..R2181-003, R2308-*, R7766-* |
| `dns/transport/udp` | `internal/dnsresolver` | `resolveUDP`, `resolveHost`, `parseDNSResponse` | R1035-019, R1035-020 |
| `dns/transport/tcp` | `internal/dnsresolver`, `internal/dnswire` | `resolveTCP`, `NewDNSTCPConn` | R1035-021, R7766-001..R7766-018 |
| `dns/transport/dot` | `internal/dotresolver` | `New`, `resolveQuery`, `dialTLS`, `Health` | R7858-*, R8310-* |
| `dns/transport/doh` | `internal/dohresolver`, `internal/dohtransport{11,2,3}` | `New`, `resolveQuery`, `Health`, `selector.do` | R8484-* |
| `dns/transport/doq` | `internal/doqresolver` | `New`, `resolveQuery`, `dialQUIC`, `Health` | R9250-* |
| `dns/cache` | `internal/dnscache` | `New`, `Get`, `Set`, `SetNegative`, `clampTTL` | R1035-012, R2181-001..R2181-002, R2308-* |
| `proxy/http/connect` | planned `internal/sawkins` HTTP layer | CONNECT stream state and TCP relay | HCON-*, H2CON-*, H3CON-* |
| `proxy/http/h2` | planned HTTP/2 codec | HTTP/2 frames, SETTINGS, stream errors | H2CON-*, HEXT2-* |
| `proxy/http/h3` | planned HTTP/3 codec | HTTP/3 frames, SETTINGS, stream errors | H3CON-*, H3S-*, HEXT3-* |
| `proxy/http/extconnect` | planned HTTP layer | `:protocol` dispatch and Extended CONNECT settings | HEXT2-*, HEXT3-* |
| `proxy/http/datagram` | planned HTTP layer | HTTP Datagram and Capsule codec | HDG-*, H3DG-* |
| `proxy/http/udp` | planned HTTP layer | CONNECT-UDP session, Context IDs, target resolution | CUDP-* |
| `proxy/http/bind` | planned HTTP layer | CONNECT-UDP-BIND, compression capsules, public addresses | CUL-* |
| `proxy/http/fields` | planned HTTP layer | Structured Fields and Proxy-Status | HPS-*, SF-* |
| `proxy/http/uri` | planned HTTP layer | URI Template expansion and QUIC varints | UT-*, QVAR-* |

The per-requirement `component` field in `index.json` is the authoritative mapping for validation.

## 3. Validation procedure (for the later session)

1. Read `spec/README.md`, the card for the requirement, and its vector.
2. Build a probe or test that exercises the component through its observable boundary:
   - SOCKS5: a TCP client against a local listener; a UDP socket for the relay.
   - DNS wire: feed byte slices to `dnswire` parsers; compare fields.
   - Resolvers: a local UDP/TCP/TLS/HTTPS/QUIC test server; inject a fake clock for TTLs.
   - HTTP: an HTTP/2 or HTTP/3 test client against a local TLS listener; a UDP echo target; injected DNS resolvers; record stream frames and datagrams separately.
3. Record two separate axes:
   - **source conformance**: does the implementation match the card? (`pass` / `diverge` / `not
     implemented`),
   - **target conformance**: is a vector covered by a test? (`covered` / `uncovered`).
4. Do not use the implementation output as the expected value. The expected value is in the vector.
5. For a divergence, record the card ID, vector ID, observed behavior, and the smallest source
   locator. A divergence is not a SPEC change unless the card itself is wrong.
6. For an unimplemented requirement, record `not implemented` rather than `pass`.
7. Use the vector's `target` field in `index.json`: `["T1"]` means the expected value is
   target-observable; `[]` means protocol context and is not a target failure.

## 4. Known validation leads (not findings)

These come from the prior code inventory; they are leads only. The validation session must confirm or
reject each against the card.

| Lead | Card(s) to check | Prior evidence | Status |
|---|---|---|---|
| GSSAPI is out of target scope (SD-18); S5-008, S5-011, and S5-034 are not target-mapped. | S5-008, S5-011, S5-034 | Product decision | excluded (SD-18) |
| CONNECT dial failures may all map to REP `0x05`. | S5-020 | `internal/sawkins/server.go` reply mapping. | resolved: `replyCodeForDialError` distinguishes refused, network unreachable, host unreachable, timeout, and general failure. |
| A domain request may be resolved before CMD validation. | S5-013, S5-018 | `handleRequest` dispatch order. | resolved: CMD is validated before the address is parsed or resolved. |
| UDP forwarding may dial a fresh socket per datagram. | S5-028..S5-030 | `processForwardRequest`. | accepted: a SOCKS5 UDP association is connectionless (D-11). |
| The cache TTL/shard knobs may be hardcoded. | R2181-002, R2308-003 | `dnsclient.New` cache construction. | resolved: `cache_*` knobs are plumbed, including the per-shard bound. |
| DoH may use a non-zero DNS ID. | R8484-008 | `dohresolver` query builder. | resolved: the DoH query carries ID 0. |
| DoH transport selection is target-only: the resolver probes HTTP/3, then HTTP/2, then HTTP/1.1 and keeps the first successful version per upstream. | R8484-013 | `dohresolver/selector.go`, `internal/dohtransport{11,2,3}`. | target-only: HTTP/2 is still probed before HTTP/1.1, so R8484-013 holds; HTTP/3 is an implementation-defined transport. |
| DoQ may use a non-zero DNS ID. | R9250-007 | `doqresolver` query builder. | resolved: the DoQ query carries ID 0 and is padded. |
| DoT may not implement Strict/Opportunistic profile selection. | R8310-001..R8310-015 | `dotresolver.New` TLS config. | resolved: `strict_privacy` excludes cleartext resolvers; SPKI pins are supported. |
| DNSSEC DO/CD/AD bits may be parsed but not set/interpreted; R4035-001 and R4035-003 are not target-mapped (non-validating stub / server role). | R4035-002 | `dnswire` parsers and the query builder. | decided (SD-20): DO stays 0 by design; CD is unset. |
| RFC 9460 SVCB/HTTPS params may not be validated for key ordering. | R9460-002 | `ParseHTTPSRecord`. | resolved: key order, lengths, and uncompressed TargetName are validated. |
| `dns_debug` may be stored but not applied. | none (config, not protocol) | prior code inventory. | resolved: `New` applies `Debug`, and DNS decisions are logged when it is set. |
| No HTTP proxy listener exists yet. | HCON-*, H2CON-*, H3CON-*, HEXT2-*, HEXT3-* | The target model has no HTTP codec or listener. | open (T-10). |
| SOCKS5 UDP relay and CONNECT-UDP may share ACL code but have different lifetime rules. | S5-026, CUDP-020 | `handleUDPAssociate` owns the SOCKS5 association. | open: validate when CONNECT-UDP is implemented. |
| CONNECT-UDP-BIND compression capsules have no implementation. | CUL-008..CUL-041 | No draft-16 types exist in the tree. | open (T-10). |
| Structured Fields may be parsed as plain strings. | SF-001..SF-005, HDG-021, CUL-032 | No RFC 9651 parser is present. | open (T-10). |
| HTTP/3 datagrams depend on the QUIC stack exposing max_datagram_frame_size. | H3DG-001..H3DG-007 | The DoQ resolver uses the QUIC stack but not datagrams. | open (T-10). |

## 5. Out-of-scope target surface

The implementation has no authoritative DNS server, no DoH/DoQ server, no DNSSEC validator, no
zone-transfer client, and no SOCKS5 client. It also has no HTTP proxy client and no HTTP/1.1
CONNECT path. Requirements in those roles are not target-mapped; they remain in the protocol model
for completeness only where they describe messages the target parses.

R4035-001 is not target-mapped: the target does not validate DNSSEC, so the DO-bit obligation for a
validating resolver does not apply. R4035-002 (CD unset) remains target-mapped and is conforming.

A DNS-server-scope card (for example R7766-005, R7766-009, R7766-013, R7766-017, R7858-001,
R7858-015, R6891-003, R6891-009, R7871-004, R7873-003, R7314-002, R7314-003, R4035-003,
R2308-005, R2308-007, R2308-008, R9250-020) has an empty `target` array in `index.json`. Do not
validate it against the client; it is a gateway or server obligation that the client only observes.
The SRV selection cards R2782-002..R2782-006 and the SVCB consumer cards R9460-004..R9460-006 are
also not target-mapped because the target does not consume those records.
