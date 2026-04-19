# Sawkins Standards SPEC

Portable, source-grounded SPEC for the standards surface implemented by Sawkins.

- **Sources:** S1 RFC 1928; S2 RFC 1929; S3 RFC 1035; S4 RFC 1034; S5 RFC 2181; S6 RFC 2308;
  S7 RFC 3596; S8 RFC 7766; S9 RFC 7858; S10 RFC 8310; S11 RFC 8484; S12 RFC 9250; S13 RFC 6891;
  S14 RFC 5001; S15 RFC 7871; S16 RFC 7873; S17 RFC 7314; S18 RFC 7830; S19 RFC 2782; S20 RFC 3403;
  S21 RFC 8659; S22 RFC 9460; S23 RFC 4034; S24 RFC 4035; S25 RFC 9110; S26 RFC 9113; S27 RFC 9114;
  S28 RFC 8441; S29 RFC 9220; S30 RFC 9297; S31 RFC 9298; S32 RFC 9221; S33 RFC 9000; S34
  draft-ietf-masque-connect-udp-listen-16; S35 RFC 9651; S36 RFC 9209; S37 RFC 6570.
- **Authority:** SOCKS5 wire/negotiation/replies/UDP -> S1; SOCKS5 username/password -> S2;
  DNS messages/wire/UDP/TCP/resolver -> S3; DNS alias processing -> S4; RRSet/TTL/CNAME
  clarifications -> S5; negative caching -> S6; AAAA -> S7; DNS over TCP -> S8 (updates S3);
  DoT transport -> S9; DoT usage profiles/authentication/TLS profile -> S10 (updates S9);
  DoH -> S11; DoQ -> S12; EDNS(0) core -> S13; EDNS option formats -> S14-S18; SRV -> S19;
  NAPTR -> S20; CAA -> S21; SVCB/HTTPS -> S22; DNSSEC RR formats -> S23; DO/CD/AD bits -> S24.
  HTTP CONNECT semantics -> S25; HTTP/2 CONNECT mapping -> S26; HTTP/3 CONNECT mapping -> S27;
  HTTP/2 Extended CONNECT -> S28; HTTP/3 Extended CONNECT -> S29; HTTP Datagrams and Capsules -> S30;
  CONNECT-UDP -> S31; QUIC DATAGRAM transport -> S32; QUIC varints/stream IDs -> S33;
  CONNECT-UDP-BIND draft-16 -> S34; Structured Fields -> S35; Proxy-Status -> S36; URI Template -> S37.
- **Conflict rule:** the newer/updating RFC wins in its domain (S8 over S3 TCP, S10 over S9 profile,
  S21 over the obsolete RFC 6844, S35 over the obsolete RFC 8941). S22 is the SVCB/HTTPS RR authority;
  RFC 9462 is Discovery of Designated Resolvers, not the RR format, so it is not used for R9460.
  Generic CONNECT authority is S25 for semantics, S26 for HTTP/2, and S27 for HTTP/3. S29 is the
  HTTP/3 adaptation of S28 Extended CONNECT, not a generic CONNECT authority. S34 is a version-pinned
  draft and yields to any later RFC that replaces it. The implementation is never the authority; it is
  only a target.
- **Roles:** the canonical protocol model covers the endpoint obligations the RFCs define (SOCKS5
  client/server; DNS client/server; HTTP proxy server/client). The **target** roles are the implemented
  ones: SOCKS5 **server**, DNS **client/resolver**, and HTTP **proxy server** for CONNECT,
  Extended CONNECT, CONNECT-UDP, and CONNECT-UDP-BIND. DNS-server, SOCKS5-client, HTTP-client, and
  DNSSEC-validator cards are protocol context only and are not target-mapped.
- **Scope:** RFC 1928 §3-7 and RFC 1929 §2; RFC 1035 §2.3.1, §2.3.3-4, §3, §4, §7.2-7.3; RFC 1034 §4.3.2;
  RFC 2181; RFC 2308; RFC 3596; RFC 7766; RFC 7858; RFC 8310; RFC 8484; RFC 9250; RFC 6891;
  RFC 5001/7871/7873/7314/7830 option formats; RFC 2782/3403/8659/9460/4034 RR formats;
  RFC 4035 DO/CD/AD bit semantics; RFC 9110 §9.3.6; RFC 9113 §8.5 and §7 CONNECT_ERROR;
  RFC 9114 §4.4 and the CONNECT-related error codes; RFC 8441; RFC 9220; RFC 9297; RFC 9298
  §2-5 for the HTTP/2 and HTTP/3 paths; draft-ietf-masque-connect-udp-listen-16 §2-8;
  RFC 9221; RFC 9000 §2.1 and §16; RFC 9209; RFC 9651; RFC 6570.
- **Out of scope for the target:** the SOCKS5 client role and GSSAPI mechanism details
  (RFC 1961/2743); DNS server, authoritative, recursive-server, zone-transfer, dynamic-update, and
  NOTIFY behavior; DNSSEC signature validation, trust anchors, and authenticated denial of
  existence; DoDTLS (RFC 8094); the protocol state machines of ECS, NSID, Cookies, and EXPIRE (only
  their wire formats); master files; DoH/DoQ server roles. RFC 1928's GSSAPI **support** requirement
  remains in the canonical model but is **out of target scope** for Sawkins (product decision,
  `history/defects.md` SD-18); the mechanism is not implemented. R4035-001 (the DO bit for a
  validating stub) is likewise not target-mapped: the target is a non-validating stub and queries
  carry DO=0 by design (SD-20).
  For HTTP, out of scope are the HTTP/1.1 CONNECT wire path, the RFC 9298 HTTP/1.1 Upgrade path, the
  WebSocket application protocol (RFC 6455), gadget/application semantics above `:protocol`, HTTP/3
  server push, and proxy-authentication mechanisms beyond the RFC 9110 requirement that proxy
  authentication may establish tunnel authority.
- **Deliverable:** multi-deliverable — protocol/standard canonical model; partial/role-scoped
  views for the SOCKS5 server, DNS client, and HTTP proxy server; implementation target map for the
  later validation session.
- **Target mapping:** a card whose `scope` is a DNS server role has an empty `target` array in
  `index.json` and is not exercised by validation. SOCKS5 server cards are target-mapped because
  that is the implemented role. HTTP proxy-server and shared HTTP cards are target-mapped; HTTP
  client-only cards are context and have an empty `target` array. Each vector row in `index.json`
  also carries a `target` field; `[]` marks a protocol-context vector that a target validator must
  not treat as a failure.
- **Layout:** `model/requirements.md` (canonical cards), `model/domain.md` (formats/entities),
  `model/coverage.md` (source coverage), `model/interactions.md` (precedence), `model/traces.md`
  (sequences); `conformance/` (vectors, negative cases, traces); `views/protocol/` (role views);
  `target/profile.md` (implementation map); `history/` (non-normative pass log and defects).
- **Index:** `index.json`.
- **History:** `history/extraction.md` (passes, N-version derivations), `history/defects.md`
  (SPEC defects and source gaps).

## Conformance vocabulary

| Class | Meaning |
|---|---|
| `must` | RFC MUST / REQUIRED / SHALL. |
| `should` | RFC SHOULD / RECOMMENDED. |
| `may` | RFC MAY / OPTIONAL. |
| `profile` | A named usage profile choice. |
| `implementation-defined` | The RFC leaves the value or policy to the implementation. |

Status values: `specified`, `ambiguous`, `undefined`, `out-of-scope`, `superseded`.

## How to read this SPEC

1. Read this profile for authority and scope.
2. Open `index.json`, locate a requirement ID, then read its row in `model/requirements.md`.
3. Read its vectors in `conformance/`.
4. For an implementation question, read `target/profile.md`.

A view may cite a card but never restates a different rule. A `superseded` card is never
implemented.
