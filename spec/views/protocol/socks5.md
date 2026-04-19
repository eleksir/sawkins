# SOCKS5 server view

Role: **server**. The client role and GSSAPI mechanism are out of scope. This view cites canonical
cards; it does not create rules.

## State machine

```text
accept -> method-negotiation -> method-subnegotiation -> request -> reply -> relay -> closed
```

- `method-negotiation`: greeting parse, method selection (S5-001..S5-009).
- `method-subnegotiation`: no-auth is immediate; username/password runs SA-001..SA-006.
- `request`: one request is parsed (S5-012..S5-018).
- `reply`: success or failure (S5-019..S5-024).
- `relay`: CONNECT/BIND byte relay or UDP association (S5-025..S5-034).

## Method negotiation

The server reads VER, NMETHODS, and METHODS. It selects one offered method and replies with VER and
METHOD. If none is acceptable it selects `0xFF`. The method value table and the GSSAPI/user-password
support requirements are S5-007..S5-009. See `T-S5-CONNECT` and `T-S5-AUTH`.

## Request and reply

The request carries CMD, ATYP, DST.ADDR, and DST.PORT. The three commands and three address types are
S5-013..S5-017. A reply carries REP, ATYP, BND.ADDR, and BND.PORT; the REP table is S5-020. A failure
reply is followed by a prompt close (S5-022). BIND has a two-reply sequence (S5-024).

## UDP

A UDP association is owned by the TCP control connection (S5-026). Each datagram carries the UDP
request header (S5-028). The relay records the client IP and drops other sources (S5-030). FRAG and
the reassembly timer are S5-031..S5-033. See `T-S5-UDP`.

## Out of scope

- The client MUST close on `0xFF` and the client buffer-space reduction are client obligations; they
  are not server cards.
- GSSAPI framing and the RFC 1928 support requirement are out of target scope (SD-18); S5-008 remains canonical but is not target-mapped.
- SOCKS4 and SOCKS5 client behavior are not covered.

## Requirement index

| Phase | IDs |
|---|---|
| Negotiation | S5-001..S5-011 |
| Auth | SA-001..SA-006 |
| Request | S5-012..S5-018, S5-021 |
| Reply | S5-019..S5-024 |
| UDP | S5-025..S5-033 |
| Relay encapsulation | S5-011, S5-034 |
