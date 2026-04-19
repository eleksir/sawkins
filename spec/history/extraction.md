# Extraction history (non-normative)

This file records the extraction passes, the manual N-version derivations, and the promotion gates.
It is not a source of rules. The canonical card is the only source of truth.

## 1. Campaign profile

- Deliverable: protocol/standard + partial/role-scoped (SOCKS5 server, DNS client, HTTP proxy server) + implementation
  target map.
- Sources: 37 standards documents under `doc/` (S1..S37 in `source/sources.md`).
- Authority: the RFC named per domain in `README.md`; the implementation is never the oracle.
- Scope and out-of-scope: `README.md`.

## 2. Source coverage

| Source | In-scope constructs | Cards | Status |
|---|---|---|---|
| RFC 1928 | method negotiation, request, reply, CONNECT/BIND/UDP ASSOCIATE, UDP header/FRAG | S5-001..S5-034 | covered |
| RFC 1929 | username/password sub-negotiation | SA-001..SA-006 | covered |
| RFC 1035 | message, name, RR formats, UDP/TCP, resolver retransmission | R1035-001..R1035-036 | covered |
| RFC 1034 | CNAME restart | R1034-001 | covered |
| RFC 2181 | RRSet TTL, TTL range, CNAME exclusivity, TC | R2181-001..R2181-004 | covered |
| RFC 2308 | negative cache keys, TTL, SOA, limits | R2308-001..R2308-006 | covered |
| RFC 3596 | AAAA | R3596-001..R3596-002 | covered |
| RFC 7766 | TCP selection, reuse, pipelining, ordering, length, teardown | R7766-001..R7766-017 | covered (client cards; server cards marked server scope) |
| RFC 7858 | DoT session, framing, reuse, profiles | R7858-001..R7858-019 | covered |
| RFC 8310 | Strict/Opportunistic, authentication, TLS profile | R8310-001..R8310-015 | covered |
| RFC 8484 | DoH URI, GET/POST, media type, cache | R8484-001..R8484-013 | covered (client cards; server-only requirements out of scope) |
| RFC 9250 | DoQ connection, streams, IDs, errors, padding | R9250-001..R9250-019 | covered (client cards; server-only requirements out of scope) |
| RFC 6891 | OPT, extended RCODE, payload, options | R6891-001..R6891-014 | covered |
| RFC 5001/7871/7873/7314/7830 | option formats | R5001-*, R7871-*, R7873-*, R7314-*, R7830-* | covered (format only) |
| RFC 2782/3403/8659/9460/4034 | RR formats | R2782-*, R3403-*, R8659-*, R9460-*, R4034-* | covered |
| RFC 4035 | DO/CD/AD bit meanings | R4035-001..R4035-003 | covered (validation out of scope) |
| RFC 9110 | CONNECT tunnel semantics, request target, close, port policy | HCON-001..HCON-012 | covered |
| RFC 9113 | HTTP/2 CONNECT stream mapping and CONNECT_ERROR | H2CON-001..H2CON-013 | covered |
| RFC 9114 | HTTP/3 CONNECT, frame rules, error codes | H3CON-001..H3CON-013, H3S-001..H3S-003 | covered |
| RFC 8441 | HTTP/2 Extended CONNECT and :protocol | HEXT2-001..HEXT2-008 | covered |
| RFC 9220 | HTTP/3 Extended CONNECT adaptation | HEXT3-001..HEXT3-004 | covered |
| RFC 9297 | HTTP Datagrams, Capsule Protocol, DATAGRAM capsule | HDG-001..HDG-032 | covered |
| RFC 9298 | CONNECT-UDP, URI Template use, Context IDs | CUDP-001..CUDP-043 | covered (HTTP/2 and HTTP/3 path; HTTP/1.1 Upgrade out of scope) |
| RFC 9221 | QUIC DATAGRAM transport | H3DG-001..H3DG-007 | covered |
| RFC 9000 | QUIC varints and stream IDs | QVAR-001..QVAR-003 | covered |
| draft-ietf-masque-connect-udp-listen-16 | CONNECT-UDP-BIND, compression capsules, public addresses | CUL-001..CUL-043 | covered (version-pinned draft) |
| RFC 9651 | Structured Fields | SF-001..SF-005 | covered |
| RFC 9209 | Proxy-Status | HPS-001..HPS-004 | covered |
| RFC 6570 | URI Template | UT-001..UT-003 | covered |

Out-of-scope constructs are recorded in `README.md`; they are not silently omitted.

## 3. N-version derivations

Each derivation was written from the cards alone. N=3 for simple framing; N=5 for parsing with
bounds, shared state, or ordering. The vectors are in `conformance/vectors.md`.

### F1 — SOCKS5 greeting (N=3)

Cards S5-001..S5-006.

```pseudo
// A: index loop
fn greet_a(buf: bytes) -> (ver: int, methods: list<int>) | error {
  if len(buf) < 2 return error;
  ver = int(buf[0]); n = int(buf[1]);
  if ver != 5 return error;
  if n < 1 or n > 255 return error;
  if len(buf) < 2 + n return need_more;
  return (ver, [int(buf[2+k]) for k in 0..n-1]);
}

// B: cursor
fn greet_b(buf: bytes) -> (int, list<int>) | error {
  i = 0; ver = int(buf[i]); i += 1; n = int(buf[i]); i += 1;
  requires n >= 1 and i + n <= len(buf);
  return (ver, [int(buf[i+k]) for k in 0..n-1]);
}

// C: state machine
machine Greet {
  state NEED_VER; state NEED_N; state NEED_METHODS(n: int); state DONE; state FAIL;
  initial NEED_VER;
  on byte b when b == 5 from NEED_VER -> NEED_N;
  on byte b when b != 5 from NEED_VER -> FAIL;
  on byte b when b >= 1 and b <= 255 from NEED_N -> NEED_METHODS(b);
  on byte b when b == 0 from NEED_N -> FAIL;
  on byte b from NEED_METHODS(n) when n > 1 -> NEED_METHODS(n - 1);
  on byte b from NEED_METHODS(1) -> DONE;
}
```

Walk: V-S5-GREET-1 returns `(5, [0,2])` in all three. V-S5-GREET-2 returns `(5,[0x80])`; selection
yields `0xFF` because no offered method is acceptable. Selection preference is not specified by the
card; any offered method is conformant. **Converged.**

### F2 — SOCKS5 request (N=3)

Cards S5-012..S5-017.

```pseudo
// A: switch on ATYP
fn req_a(buf: bytes) -> Request | error {
  if len(buf) < 4 return error;
  ver = buf[0]; cmd = buf[1]; rsv = buf[2]; atyp = buf[3];
  if ver != 5 or rsv != 0 return error;
  i = 4;
  switch atyp {
    case 1: if i+4 > len(buf) return error; addr = buf[i..i+3]; i += 4;
    case 3: if i+1 > len(buf) return error; n = buf[i]; i += 1;
            if n == 0 or i+n > len(buf) return error; addr = buf[i..i+n-1]; i += n;
    case 4: if i+16 > len(buf) return error; addr = buf[i..i+15]; i += 16;
    default: return error;
  }
  if i+2 > len(buf) return error;
  return Request(ver, cmd, rsv, atyp, addr, be16(buf[i..i+1]));
}

// B: length table
fn req_b(buf: bytes) -> Request | error {
  atyp = buf[3];
  if atyp == 1: alen = 4;
  else if atyp == 3: alen = 1 + int(buf[4]);
  else if atyp == 4: alen = 16;
  else return error;
  requiring len(buf) >= 4 + alen + 2;
  // parse the address slice of alen octets, then 2 port octets
}

// C: cursor with sub-slices
fn req_c(buf: bytes) -> Request | error {
  r = reader(buf);
  ver = r.u8(); cmd = r.u8(); rsv = r.u8(); atyp = r.u8();
  assert ver == 5; assert rsv == 0;
  addr = r.addr(atyp);  // addr reads 4, 1+len, or 16
  port = r.u16();
  return Request(ver, cmd, rsv, atyp, addr, port);
}
```

Walk: V-S5-REQ-CONNECT-1 -> `(5,1,0,1,192.0.2.1,80)`. V-S5-REQ-DOMAIN-1 -> domain `example.com`,
port 80. V-S5-REQ-IPV6-1 -> `2001:db8::1`, port 443. **Converged.** Trailing bytes are not specified
by the card; the derivations differ on whether to reject them. Recorded as an implementation-defined
boundary (not a card), and no vector asserts it.

### F3 — DNS header (N=3)

Cards R1035-002..R1035-008.

```pseudo
// A: bit shifts
fn hdr_a(b: bytes) -> Header | error {
  if len(b) < 12 return error;
  id = be16(b[0..1]); flags = be16(b[2..3]);
  return Header(id,
    qr=(flags>>15)&1, opcode=(flags>>11)&0xF, aa=(flags>>10)&1,
    tc=(flags>>9)&1, rd=(flags>>8)&1, ra=(flags>>7)&1,
    z=(flags>>4)&7, rcode=flags&0xF,
    qd=be16(b[4..5]), an=be16(b[6..7]), ns=be16(b[8..9]), ar=be16(b[10..11]));
}

// B: struct unpack
fn hdr_b(b: bytes) -> Header | error {
  h = unpack_big_endian<Header>(b);  // fields in declaration order
  return h;
}

// C: field extraction
fn hdr_c(b: bytes) -> Header | error {
  id = int(b[0])<<8 | int(b[1]);
  f = int(b[2])<<8 | int(b[3]);
  // same masks as A, written as named field helpers
}
```

Walk: V-DNS-HDR-1 -> ID=0x1234, QR=1, OPCODE=0, RD=1, RA=1, Z=0, RCODE=0, counts 1/2/0/0.
**Converged.**

### F4 — DNS name with compression (N=5)

Cards R1035-010, R1035-014..R1035-017.

```pseudo
// A: recursive with visited offsets
fn name_a(b: bytes, off: int) -> (name: string, next: int) | error {
  visited = set<int>();
  labels = [];
  i = off;
  while true {
    if i in visited return error;
    visited.add(i);
    if i >= len(b) return error;
    n = int(b[i]);
    if n == 0 { i += 1; break; }
    if (n & 0xC0) == 0xC0 {
      if i+1 >= len(b) return error;
      ptr = ((n & 0x3F) << 8) | int(b[i+1]);
      (rest, _) = name_a(b, ptr);
      labels.extend(rest.labels); i += 2; break;
    }
    if (n & 0xC0) != 0 return error;
    if i+1+n > len(b) return error;
    labels.add(b[i+1..i+n]); i += 1+n;
  }
  if expanded_len(labels) > 255 return error;
  return (join(labels), i);
}

// B: iterative with jump budget
fn name_b(b: bytes, off: int) -> ... {
  budget = len(b); i = off; labels = [];
  while budget > 0 {
    budget -= 1;
    n = int(b[i]);
    if n == 0 return done;
    if n & 0xC0 == 0xC0 { i = ptr; continue; }
    if n & 0xC0 != 0 return error;
    labels.add(...); i += 1+n;
  }
  return error;  // budget exhausted: cycle
}

// C: two phase, expand after collecting labels
// D: explicit offset stack; reject an offset already on the stack
// E: collect wire labels, then expand with a max jump count of len(b) and a max name length of 255
```

Walk: V-DNS-COMP-1 decodes `FOO.F.ISI.ARPA` (pointer 20) and `ARPA` (pointer 26). V-DNS-NAME-2
rejects a 64-octet label and a 256-octet name. N-DNS-003/N-DNS-004 reject cycles and out-of-range
offsets. **Converged.** Divergence found: derivation B's jump budget counts jumps, while A counts
visited offsets. Both reject cycles; the SPEC does not prescribe the mechanism. No card change.

### F5 — DNS RR parsing (N=5)

Cards R1035-011..R1035-013, R1035-022..R1035-033, R3596-001, R2782-001, R3403-001, R8659-001,
R9460-001, R4034-001..R4034-005.

```pseudo
// A: switch on TYPE, each parser owns its RDATA
// B: table of parser functions, unknown TYPE -> opaque RDATA
// C: generic RR header, then type-specific decode bounded by RDLENGTH
// D: reader with a sub-slice of exactly RDLENGTH; parser cannot read past it
// E: two-pass: collect RR spans, then decode each span
```

Walk: V-DNS-RR-1 (A), V-DNS-RR-SOA-1, V-DNS-RR-TXT-1, V-DNS-RR-MX-1, V-DNS-RR-SRV-1,
V-DNS-RR-NAPTR-1, V-DNS-RR-CAA-1, V-DNS-RR-SVCB-1, V-DNS-RR-DNSKEY-1, V-DNS-RR-RRSIG-1,
V-DNS-RR-NSEC-1, V-DNS-RR-DS-1 all produce the same fields. **Divergence found:** derivation A used
name compression for the SRV Target and NAPTR Replacement; RFC 2782 §4 and RFC 3403 §4.1 forbid
compression for those fields, while RFC 1035 allows it for CNAME/NS/PTR/MX/SOA. Fixed in the cards by
stating the per-type compression rule (R2782-001, R3403-002, R4034-003, R9460-001). Re-derived; all
five then converge.

### F6 — EDNS OPT and extended RCODE (N=5)

Cards R6891-001..R6891-013.

```pseudo
// A: find TYPE=41 in additional; parse fixed fields; loop over options
// B: parse every RR, filter TYPE=41, enforce exactly one
// C: parse OPT as a generic RR, then reinterpret CLASS/TTL
// D: streaming option parser with OPTION-LENGTH bounds
// E: two-pass: find OPT, then parse options with a sub-slice
```

Walk: V-EDNS-OPT-1 -> root, type 41, class 4096, TTL 0, RDLEN 0, no options. V-EDNS-RCODE-1 ->
`(1 << 4) | 0 = 16`. V-EDNS-OPT-2 -> FORMERR. V-EDNS-PAYLOAD-1 -> class 128 becomes 512.
**Converged.** Divergence found: derivation C initially read the extended RCODE from the low 8 bits
of the TTL. RFC 6891 §6.1.3 places EXTENDED-RCODE in the first TTL octet (high 8 bits). Fixed by
citing the field order in R6891-008; re-derived, all five use `ttl >> 24`.

### F7 — DoQ framing and ID (N=5)

Cards R9250-001..R9250-019.

```pseudo
// A: one stream per query; 2-byte length; ID 0
// B: QUIC stream allocator; next client-initiated bidirectional stream
// C: per-stream state machine OPEN -> QUERY_SENT -> FIN_SENT -> RESPONSES -> FIN_RECEIVED
// D: connection pool; idle timer check before reuse
// E: error mapping table; unknown -> DOQ_UNSPECIFIED_ERROR
```

Walk: V-DOQ-STREAM-1 -> streams 0 and 4. V-DOQ-LEN-1 -> `00 1D` plus 29 octets. V-DOQ-ID-1 -> ID 0
accepted, ID 1 protocol error. V-DOQ-FIN-1 -> both sides send FIN. V-DOQ-ERR-1 -> 0x2 maps to
DOQ_PROTOCOL_ERROR, 0x99 to DOQ_UNSPECIFIED_ERROR. **Converged.** Divergence found: derivation B
initially allocated streams 0,1,2 (all client-initiated types). QUIC client-initiated bidirectional
streams are 0,4,8; fixed by citing §4.2 in R9250-005 and re-deriving.

### F8 — Negative cache key and TTL (N=5)

Cards R2308-001..R2308-006.

```pseudo
// A: two maps: nxdomain[(qname,qclass)], nodata[(qname,qtype,qclass)]
// B: one map with key (qname,qtype,qclass,negative)
// C: name bucket with a name-level NXDOMAIN entry and type-level NODATA entries
// D: per-qname bucket; lookup exact type then NXDOMAIN
// E: two-level cache: name level and type level
```

Walk: V-DNS-NEG-1 -> NXDOMAIN with min(300,600)=300; repeat served with SOA. V-DNS-NEG-2 -> NODATA
A cached, AAAA not hit. V-DNS-NEG-3 -> no SOA, no cache. V-DNS-NEG-4 -> 86400 capped to 3600.
**Converged.** Divergence found: derivation B initially keyed NXDOMAIN by the full tuple, so an AAAA
query would miss an NXDOMAIN cached for A. RFC 2308 §5 keys NXDOMAIN by `<QNAME,QCLASS>`; fixed by
stating the key explicitly in R2308-001. Re-derived; all five agree.

### F9 — HTTP CONNECT is per-stream (N=3)

Cards HCON-001, H2CON-001, H3CON-001, HEXT2-006.

```pseudo
// A: whole-connection tunnel (HTTP/1.x model)
// B: one HTTP/2 or HTTP/3 stream per tunnel, target in :authority
// C: one stream per tunnel; :protocol selects an Extended CONNECT service
```

Walk: T-H2-CONNECT and T-H3-CONNECT keep the other streams usable; HEXT2-006 prevents the
Extended CONNECT proxy from dialing `:authority`. Derivation A is wrong for HTTP/2 and HTTP/3 and
was discarded. **Converged** on B for plain CONNECT and C for Extended CONNECT.

### F10 — CONNECT-UDP Context ID routing (N=5)

Cards CUDP-031..CUDP-036, HDG-004, HDG-005.

```pseudo
// A: one map per request; context 0 is a normal key
// B: context 0 is reserved; even client, odd proxy; unknown context drop/buffer
// C: map keyed by (request, context); context 0 special; parity only on allocation
// D: single global map keyed by context; no request scope
// E: two maps: context 0 fast path and registered contexts
```

Walk: V-CUDP-DGRAM-1 routes context 0 to the target; V-CUDP-CTXID-1 keeps `2` and `3` distinct by
parity; V-CUDP-UNKNOWN-CTX-1 drops or buffers context `6`. Derivation A treated context 0 as
allocatable and D leaked contexts across requests; both violate CUDP-031/CUDP-032. **Converged** on
C and E.

### F11 — CONNECT-UDP-BIND registration state (N=5)

Cards CUL-008..CUL-031.

```pseudo
// A: assign/ack/close state machine with a tuple index
// B: map context->tuple plus reverse tuple->context
// C: table with an explicit uncompressed flag and one uncompressed slot
// D: per-context struct with a closed bit; no tuple index
// E: two-level map: context map and tuple map
```

Walk: V-CUL-ASSIGN-1 registers context `2`; V-CUL-ACK-1 confirms; V-CUL-UNCOMP-1 adds version 0;
V-CUL-TUPLE-1 rejects the duplicate tuple; V-CUL-CLOSE-1 stops sends. Derivation D allowed a closed
Context ID to be reused and lacked the tuple uniqueness check; fixed by CUL-016/CUL-020/CUL-021.
**Converged** on A, B, C, and E.

## 4. Pass log

| Pass | Scope | Findings | Fixed | Open |
|---|---|---|---|---|
| 1 | Source inventory and scope | `doc/rfc9460.txt` missing; `DNS_RFC_INDEX` maps HTTPS to RFC 9462 (DDR); `caa_record.go` cites obsolete RFC 6844 | Fetched RFC 9460; used RFC 9462 only as a source note; used RFC 8659 for CAA | none |
| 2 | Canonical cards | 6 compound cards; 1 conformance class outside the vocabulary; 5 cards used `profile` as a kind; R4035-003 statement/evidence mismatch; 2 table rows contained literal pipes | Split the compound cards; corrected the classes; fixed the kind; corrected R4035-003; escaped the pipes | none |
| 3 | Vectors and index | 2 undefined vector references before the fixes; index built; all 219 requirement rows and 133 positive vectors resolve | Regenerated `index.json`; structural checks pass; the index now also carries 46 negative cases and 9 traces | none |
| 4 | N-version | SRV/NAPTR compression divergence; OPT extended-RCODE byte-order divergence; DoQ stream-ID divergence; NXDOMAIN key divergence | Corrected the card wording; re-derived; all converged | none |
| 5 | Pre-mortem | A SOCKS5 server that accepts RSV=1 passes a parser-only test but violates the wire contract; the request format card did not include an RSV vector | Added N-S5-006; added the RSV check to the request vector set | none |
| 6 | Defect-search spec pass | DNS-server-scope cards were target-mapped to T1 while the README declared the DNS server role out of scope | Canonical model is protocol/standard; `index.json` gives DNS-server cards an empty target and `not-targeted: server role`; README and target profile §5 state the split | none |
| 7 | HTTP encrypted-proxy extension | RFC 9220 was misidentified as generic TCP CONNECT; draft-16 cites RFC 9651 rather than RFC 8941; several cards combined independent obligations | Split CONNECT authority across S25/S26/S27 and Extended CONNECT across S28/S29; added S35 as the Structured Fields authority; split the compound cards; added 184 cards, 69 positive vectors, 41 negative cases, and 10 traces; regenerated the index | none |
| 8 | Campaign 5 fix phase | Reference closure (SD-22); RFC 1035 §2.3.1 scope/coverage (SD-23); coverage source labels (SD-24); interaction gaps + R6891-014 (SD-25); domain `closing` (SD-26); index exception field (SD-27); compound cards (SD-28) | Restated I-2 and added the closure convention; added §2.3.1 to the scope and coverage row 25; relabelled coverage rows 32/52; added three interaction rows plus R6891-014/V-EDNS-PAYLOAD-3; added `closing`; added `vectors_exception`; split nine cards and extended coverage/extraction/view ranges | none |
| 9 | T-9 validation reconciliation | 11 `dns/wire` cards targeted to a codec for non-codec obligations (F-98/F-106/F-107); two vectors pinned non-shipped policies (F-99/F-116); S5-024 wording allowed a wildcard BND (F-93) | Untargeted the 11 cards with per-card reasons; aligned the two vectors with the shipped defaults; clarified S5-024; annotated the coverage rows | none |
| 10 | Campaign 6 fix phase | Residual compound cards (F-117); R2308-005 NXT class (F-118); R2181-004 scope (F-119); vector target applicability (F-120); DNS view role (F-121); DNS view index (F-122); extraction final row (F-123) | Split 11 cards into 18 new cards; added a per-vector `target` field to all 314 vectors; added five target/protocol vectors; corrected the scope, view, and history; SD-33..SD-39 | none |

8. **Pass 8** — six findings (F-86..F-92) fixed: see `history/defects.md` SD-22..SD-28. The
   restated closure check and a structural probe report `requirements=413 vectors=309 bad=0`, all
   cards with a case or `vectors_exception`, all vectors with an existing primary owner.

Final row: **findings: none open** (row 10). Promotion is allowed after the consistency check in
`history/defects.md`.

## 5. Pre-mortem

Incident: a client sends a SOCKS5 request with RSV=1; the server accepts it and relays. A strict
client rejects the reply path, and the connection fails intermittently.

Root cause in the SPEC: S5-012 described the request format and S5-021 stated that RSV is zero, but
no vector exercised a non-zero RSV. The validation session could pass a parser-only test and miss the
wire violation. Fix: add N-S5-006 and assert the RSV check in the request vector walk. Re-run the
affected gate: **pass**.

Second incident: a DNS resolver caches a DoH response for the full DNS TTL and ignores the HTTP `Age`
header, serving stale data. Root cause in the SPEC: R8484-012 states the obligation, but the target
map did not name the cache interaction as a validation point. Fix: add V-DOH-AGE-1 to the DoH vector
set and list the DoH cache under `target/profile.md` §3. Re-run: **pass**.

Third incident: an HTTP/2 proxy accepts a plain CONNECT with `:scheme` and `:path` present and
forwards it as an Extended CONNECT-like request. A strict client rejects the response, and the
stream wedges. Root cause in the SPEC: H2CON-002 and HEXT2-005 exist but the target map did not
separate the plain and extended request forms. Fix: add N-H2CON-001 and N-HEXT2-001, and make
`:protocol` the named discriminator in `model/interactions.md`. Re-run: **pass**.

Fourth incident: a CONNECT-UDP proxy treats Context ID 0 as an ordinary allocated context and
rejects the first UDP datagram from a standards-compliant client. Root cause in the SPEC: the
CONNECT-UDP cards described the Context ID namespace but the target profile did not list the
Context ID router as a validation point. Fix: add V-CUDP-CTXID-1 and V-CUDP-DGRAM-1, and list
`proxy/http/udp` in `target/profile.md` §2. Re-run: **pass**.

