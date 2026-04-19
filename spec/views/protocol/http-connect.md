# HTTP encrypted proxy view

Role: **proxy server** for HTTP/2 and HTTP/3 CONNECT, Extended CONNECT, CONNECT-UDP, and
CONNECT-UDP-BIND. The HTTP client role, HTTP/1.1 CONNECT, and the RFC 9298 HTTP/1.1 Upgrade path are
not target roles. This view cites canonical cards; it does not create rules.

## State machines

```text
HTTP/2 or HTTP/3 connection
  settings -> request stream -> connect-established -> relay -> closed

CONNECT-UDP request stream
  extended-connect -> udp-socket-open -> datagram-relay -> closed

CONNECT-UDP-BIND request stream
  bind-request -> bind-accepted -> context-registered -> datagram-relay -> closed
```

- `settings`: SETTINGS_ENABLE_CONNECT_PROTOCOL (`0x08`) and SETTINGS_H3_DATAGRAM (`0x33`) gate the
  features they name (HEXT2-001, HEXT3-001, HDG-010, HDG-011).
- `request stream`: plain CONNECT uses `:method = CONNECT` with `:authority` only
  (H2CON-002, H3CON-002). Extended CONNECT adds `:protocol` and requires `:scheme` and `:path`
  (HEXT2-004..HEXT2-006). CONNECT-UDP uses `:protocol = connect-udp` (CUDP-027).
- `connect-established`: a 2xx HEADERS response; DATA maps to TCP bytes (HCON-005, H2CON-005,
  H3CON-005).
- `relay`: tunnel close, FIN/END_STREAM, and transport errors follow HCON-006, H2CON-007..H2CON-012,
  and H3CON-006..H3CON-012.
- `bind-accepted`: Connect-UDP-Bind is enabled only when both sides send true (CUL-032), and the
  proxy returns Proxy-Public-Address tuples (CUL-033..CUL-037).

## CONNECT and Extended CONNECT

| Capability | HTTP/2 | HTTP/3 |
|---|---|---|
| Plain CONNECT | H2CON-001..H2CON-012 | H3CON-001..H3CON-013 |
| Extended CONNECT | HEXT2-001..HEXT2-008 | HEXT3-001..HEXT3-004 |
| Error mapping | CONNECT_ERROR `0x0a` (H2CON-011) | H3_CONNECT_ERROR `0x010f` (H3CON-010) |

A plain CONNECT request omits `:scheme` and `:path` and carries the target in `:authority`
(H2CON-002, H3CON-002). An Extended CONNECT request includes `:protocol`, `:scheme`, and `:path`,
and the proxy must not dial `:authority` as a plain CONNECT target (HEXT2-004..HEXT2-006). The
`:protocol` value selects a service; an unknown value gets 501 (HEXT3-003). Frame use on the
connected stream is DATA-only apart from permitted extension and stream-management frames
(H2CON-006, H3CON-006).

## HTTP Datagrams and Capsule Protocol

HTTP Datagrams are associated with a request stream (HDG-001, HDG-002). Over HTTP/3 they use a
Quarter Stream ID (HDG-004, HDG-005); the Capsule Protocol is the reliable alternative and the
CONNECT-UDP stream encoding (HDG-014, HDG-025). SETTINGS_H3_DATAGRAM and
max_datagram_frame_size both gate QUIC DATAGRAM frames (HDG-010, HDG-011, H3DG-001..H3DG-003).
Capsule-Protocol is an Item Boolean (HDG-021, SF-002). The Capsule Protocol is CONNECT-only in
HTTP/2 and HTTP/3, and a message that carries Content-Length, Content-Type, or Transfer-Encoding is
malformed (HDG-018, HDG-019).

## CONNECT-UDP

A CONNECT-UDP client expands a URI Template with `target_host` and `target_port`
(CUDP-001..CUDP-013) and sends an Extended CONNECT request with `:protocol = connect-udp`
(CUDP-027). The proxy resolves a DNS-name target before replying (CUDP-017, CUDP-018), opens a UDP
socket tied to the request stream (CUDP-016, CUDP-020..CUDP-022), and uses Context IDs to carry UDP
payloads (CUDP-031..CUDP-036). UDP payloads use Context ID 0; non-zero Context IDs are registered
by extensions (CUDP-031, CUDP-035).

## CONNECT-UDP-BIND

A bind request uses the same template with a target or with both variables set to the
percent-encoded wildcard (CUL-001..CUL-004). The proxy accepts with Connect-UDP-Bind true
(CUL-002, CUL-032), selects public address and port tuples, and returns them in
Proxy-Public-Address (CUL-033..CUL-037). A compressed Context ID is registered with
COMPRESSION_ASSIGN and confirmed with COMPRESSION_ACK (CUL-008..CUL-018); COMPRESSION_CLOSE
removes it (CUL-019..CUL-023). An uncompressed Context ID carries the target address and port in
each datagram (CUL-024..CUL-031). With a wildcard, Context ID 0 is forbidden (CUL-006), and
unregistered inbound payloads are dropped or buffered (CUL-040).

## Out of scope

- HTTP/1.1 CONNECT and the RFC 9298 HTTP/1.1 Upgrade path.
- WebSocket application behavior (RFC 6455) and any protocol above `:protocol`.
- HTTP/3 server push and generic HTTP cache semantics.
- Proxy-authentication mechanisms beyond HCON-012.

## Requirement index

| Area | IDs |
|---|---|
| CONNECT semantics | HCON-001..HCON-012 |
| HTTP/2 CONNECT | H2CON-001..H2CON-013 |
| HTTP/3 CONNECT | H3CON-001..H3CON-013 |
| HTTP/2 Extended CONNECT | HEXT2-001..HEXT2-008 |
| HTTP/3 Extended CONNECT | HEXT3-001..HEXT3-004 |
| HTTP/3 error codes | H3S-001..H3S-003 |
| HTTP Datagrams/Capsules | HDG-001..HDG-032 |
| QUIC DATAGRAM transport | H3DG-001..H3DG-007 |
| CONNECT-UDP | CUDP-001..CUDP-043 |
| CONNECT-UDP-BIND | CUL-001..CUL-043 |
| Proxy-Status | HPS-001..HPS-004 |
| Structured Fields | SF-001..SF-005 |
| QUIC varints | QVAR-001..QVAR-003 |
| URI Template | UT-001..UT-003 |
