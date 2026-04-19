# Domain model

This file defines the entities and state machines used by requirement cards. It does not restate
requirements; it names the objects and transitions they constrain.

## 1. Roles

| Role | Implementation | Obligations |
|---|---|---|
| SOCKS5 server | `internal/sawkins` | Accept a TCP control connection, negotiate a method, authenticate, parse one request, reply, then relay (CONNECT/BIND) or relay UDP (UDP ASSOCIATE). |
| DNS client/resolver | `internal/dnsclient` and the per-transport resolvers | Build a query, send it over a configured transport, match the response, parse the wire message, cache the result, and return addresses. |
| HTTP proxy server | none yet (planned) | Accept HTTP/2 or HTTP/3 streams, negotiate CONNECT features, establish TCP or UDP tunnels, and relay stream or datagram data. |
| DNS server | none | Out of scope. |
| SOCKS5 client | none | Out of scope. |
| HTTP proxy client | none | Out of scope. |

## 2. SOCKS5 entities and state

```text
Connection
  state: method-negotiation -> method-subnegotiation -> request -> reply -> {relay -> closed | closing -> closed}
  fields: version, selected_method, request, reply, control_conn, udp_assoc

MethodNegotiation
  VER: 1 octet = 0x05
  NMETHODS: 1 octet
  METHODS: NMETHODS octets

Request
  VER: 1 octet = 0x05
  CMD: 1 octet (CONNECT 0x01 | BIND 0x02 | UDP ASSOCIATE 0x03)
  RSV: 1 octet = 0x00
  ATYP: 1 octet (IPv4 0x01 | DOMAIN 0x03 | IPv6 0x04)
  DST.ADDR: 4 | 1+len | 16 octets
  DST.PORT: 2 octets, network order

Reply
  VER: 1 octet = 0x05
  REP: 1 octet (0x00..0x08 defined)
  RSV: 1 octet = 0x00
  ATYP: 1 octet
  BND.ADDR: 4 | 1+len | 16 octets
  BND.PORT: 2 octets, network order

UDPDatagram
  RSV: 2 octets = 0x0000
  FRAG: 1 octet (0x00 standalone; 0x01..0x7F position; high bit = end)
  ATYP: 1 octet
  DST.ADDR: 4 | 1+len | 16 octets
  DST.PORT: 2 octets
  DATA: remaining octets
```

State rules:

- `method-subnegotiation` is entered only after a non-`0xFF` method selection.
- `request` is reached only after the selected method's subnegotiation succeeds.
- A failure reply moves the connection to `closing` and the TCP connection is terminated.
- A UDP association is owned by the TCP control connection; when that TCP connection ends, the
  association ends.
- A fragment queue is per association and is reset by its timer or a lower FRAG value.

## 3. DNS message entities

```text
DNSMessage
  header: Header
  question: list<Question>          // QDCOUNT entries
  answer: list<RR>                 // ANCOUNT entries
  authority: list<RR>              // NSCOUNT entries
  additional: list<RR>            // ARCOUNT entries

Header
  ID: 16 bits
  QR: 1 bit
  OPCODE: 4 bits
  AA: 1 bit
  TC: 1 bit
  RD: 1 bit
  RA: 1 bit
  Z: 3 bits
  RCODE: 4 bits
  QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT: 16 bits each

Question
  QNAME: domain-name
  QTYPE: 16 bits
  QCLASS: 16 bits

RR
  NAME: domain-name
  TYPE: 16 bits
  CLASS: 16 bits
  TTL: 32 bits
  RDLENGTH: 16 bits
  RDATA: RDLENGTH octets

OPTPseudoRR (TYPE 41)
  NAME: root
  CLASS: requestor UDP payload size
  TTL: EXTENDED-RCODE (8) | VERSION (8) | DO (1) | Z (15)
  RDATA: list<EDNSOption>

EDNSOption
  OPTION-CODE: 16 bits
  OPTION-LENGTH: 16 bits
  OPTION-DATA: OPTION-LENGTH octets
```

Domain-name encoding:

- A name is a sequence of labels, each `len(1) + label(len)`, terminated by a zero length octet.
- A label length octet has its top two bits clear and is at most 63.
- A total name is at most 255 octets including length octets and the root terminator.
- A compression pointer is two octets: top two bits `11`, lower 14 bits an offset from the start
  of the message. A name may be labels + pointer, or a pointer alone.

## 4. DNS transport state

| Transport | Framing | Correlation | Default port |
|---|---|---|---|
| UDP | one message per datagram; <=512 octets without EDNS | Message ID; no ordering guarantee | 53 |
| TCP | 2-octet length field + message | Message ID (+ question tuple when present) | 53 |
| DoT | TLS over TCP, then 2-octet length + message | Message ID (+ question tuple) | 853 |
| DoH | HTTPS request/response; `application/dns-message` body | HTTP exchange; DNS ID should be 0 | 443 |
| DoQ | QUIC stream, 2-octet length + message; one stream per query | stream; DNS ID must be 0 | 853/UDP |

Transport states:

```text
idle -> connecting -> handshaking -> established -> draining -> closed
```

- A transport failure in `connecting`/`handshaking` is a connection failure; in-flight transactions
  are abandoned.
- A DoH exchange is one HTTP request/response pair; an HTTP 2xx can carry a DNS failure RCODE.
- A DoQ transaction is one client-initiated bidirectional stream; the query and response both carry
  a FIN on that stream.

## 5. Cache entities

```text
CacheEntry
  key: (qname, qtype, qclass, negative?)
  addresses: list<IP> | empty
  expires_at: timestamp
  negative: bool

NegativeEntry
  NXDOMAIN: key = (qname, qclass)
  NODATA:   key = (qname, qtype, qclass)
  ttl = min(SOA.MINIMUM, SOA TTL)
```

Invariants:

- A positive entry is usable only while `now < expires_at`.
- A negative entry with no SOA is not cached.
- A cache hit does not change the wire message; it only satisfies the resolver request.

## 6. HTTP encrypted proxy entities and state

```text
HTTPProxyConnection
  state: settings -> request -> established -> relay -> closed
  fields: version, settings, stream_id, target, tcp_conn, capsule_protocol

CONNECTRequest
  :method = CONNECT
  :authority = host:port
  :scheme and :path omitted                       // plain CONNECT
  :protocol = token, :scheme, :path, :authority   // Extended CONNECT

HTTPDatagram
  association: request stream
  http3: Quarter Stream ID (i), HTTP Datagram Payload (..)
  capsule: DATAGRAM (0x00), Length (i), HTTP Datagram Payload (..)

UDPSession
  state: extended-connect -> socket-open -> datagram-relay -> closed
  fields: target_host, target_port, udp_socket, context_ids

BoundUDPSession
  state: bind-request -> bind-accepted -> context-registered -> datagram-relay -> closed
  fields: public_addresses, uncompressed_context, compressed_contexts
```

HTTP proxy state rules:

- A plain CONNECT stream is established only after a 2xx response; before that no tunnel data is sent.
- A CONNECT-UDP stream is a datagram tunnel; the UDP socket is open exactly while the request stream
  is open.
- A Context ID is scoped to one request and is never re-allocated within that request.
- A bound UDP session can have at most one uncompressed Context ID and one Context ID per target
  IP address and port tuple.
- A closed Context ID is never reused.

## 7. Identifiers

- Requirement IDs: `S5-`, `SA-`, `R1035-`, `R1034-`, `R2181-`, `R2308-`, `R3596-`, `R7766-`,
  `R7858-`, `R8310-`, `R8484-`, `R9250-`, `R6891-`, `R5001-`, `R7871-`, `R7873-`, `R7314-`,
  `R7830-`, `R2782-`, `R3403-`, `R8659-`, `R9460-`, `R4034-`, `R4035-`, `HCON-`, `H2CON-`,
  `H3CON-`, `HEXT2-`, `HEXT3-`, `H3S-`, `HDG-`, `H3DG-`, `CUDP-`, `CUL-`, `HPS-`, `SF-`, `QVAR-`,
  `UT-`.
- Vector IDs: `V-...`; trace IDs: `T-...`; user tasks are not used (no user-documentation
  deliverable).
