# DNS client/resolver view

Role: **client/resolver**. The authoritative/recursive server role, zone transfer, and DNSSEC
validation are out of scope. This view cites canonical cards; it does not create rules.

## Message model

A message is header, question, answer, authority, and additional (R1035-001..R1035-008). Names are
length-prefixed labels with a root terminator (R1035-010, R1035-017), with optional compression
pointers (R1035-014..R1035-016). Questions and RRs are R1035-009..R1035-013. Record formats are
grouped by type: standard RFC 1035 types, AAAA (R3596-001), SRV (R2782-001), NAPTR (R3403-001), CAA
(R8659-001), SVCB/HTTPS (R9460-001), and DNSSEC RRs (R4034-001..R4034-005).

## Transports

| Transport | Cards | Framing | Correlation |
|---|---|---|---|
| UDP | R1035-019, R1035-020 | one message per datagram; 512-byte limit without EDNS | ID; no ordering guarantee |
| TCP | R1035-021, R7766-001..R7766-017 | two-octet length field | ID + question tuple |
| DoT | R7858-001..R7858-019, R8310-001..R8310-015 | TLS, then two-octet length | ID + question tuple |
| DoH | R8484-001..R8484-013 | HTTPS request/response; `application/dns-message` | HTTP exchange; DNS ID 0 |
| DoQ | R9250-001..R9250-019 | one QUIC stream per query; two-octet length | stream; DNS ID 0 |

The TCP/DoT/DoQ groups share the match and pipeline rules; DoH is the exception because HTTP
correlates the exchange. DoQ changes the ID rule to 0. DoT and DoQ profiles are S9/S10 and S12
respectively.

## EDNS

An OPT pseudo-RR is R6891-001..R6891-014. The extended RCODE is R6891-008; payload size is
R6891-011..R6891-014; DO is R6891-010; R4035-001 is the validating-stub DO obligation and is not
target-mapped. Option formats: NSID R5001-001..R5001-003, ECS
R7871-001..R7871-004, Cookies R7873-001..R7873-003, EXPIRE R7314-001..R7314-003, Padding
R7830-001..R7830-006.

## Alias and cache behavior

The resolver follows CNAME chains (R1034-001, R2181-003), treats an RRSet with differing TTLs as an
error (R2181-001), clamps TTLs (R2181-002), and uses RFC 2308 negative caching (R2308-001..R2308-004,
R2308-006). R2308-005, R2308-007, and R2308-008 are caching-responder obligations and are not
target-mapped. Positive TTL 0 is transaction-only (R1035-012).

## Out of scope

- Authoritative and recursive server behavior, master files, AXFR/IXFR, NOTIFY, and dynamic update.
- DNSSEC signature validation, trust anchors, and authenticated denial; only RR parsing and the
  DO/CD/AD bit meanings are cards.
- The ECS/NSID/Cookies/EXPIRE protocol state machines; only their option formats are cards.
- DoDTLS (RFC 8094).
- DoH and DoQ server behavior (GET/POST server support, freshness lifetime, address validation,
  server-side zone-transfer concurrency).

## Requirement index

| Area | IDs |
|---|---|
| Wire/message | R1035-001..R1035-018, R1035-022..R1035-036 |
| UDP/TCP | R1035-019..R1035-021, R7766-001..R7766-018 |
| DoT | R7858-001..R7858-019, R8310-001..R8310-015 |
| DoH | R8484-001..R8484-013 |
| DoQ | R9250-001..R9250-023 |
| Alias/TTL | R1034-001, R2181-001..R2181-004 |
| Negative cache | R2308-001..R2308-004, R2308-006 |
| EDNS | R6891-001..R6891-014, R5001-001..R5001-003, R7871-001..R7871-004, R7873-001..R7873-003, R7314-001..R7314-003, R7830-001..R7830-006 |
| RR types | R3596-001..R3596-002, R2782-001..R2782-006, R3403-001..R3403-002, R8659-001..R8659-002, R9460-001..R9460-006, R4034-001..R4034-005, R4035-001..R4035-003 |
