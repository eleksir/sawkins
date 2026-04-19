# SPEC defect ledger

This is the SPEC's own queue (not project memory). It also records the `defect-search` **spec** pass
required before promotion.

## Invariants

| ID | Statement | Source of truth | Property check |
|---|---|---|---|
| I-1 | Every requirement ID resolves to exactly one canonical card with a valid source, status, and at least one vector or a written exception. | `model/requirements.md` + `index.json` | ID uniqueness, column count, allowed vocabulary, vector existence |
| I-2 | Every vector ID resolves to a row, cites existing requirement IDs, and is owned by exactly one primary requirement in `index.json`; every requirement card names at least one vector or a written exception. | `conformance/` + `index.json` | vector existence, requirement existence, primary-owner existence, card case/existence |
| I-3 | A view or trace cites cards but never defines a conflicting rule. | canonical cards | read-through comparison of each cited ID |
| I-4 | The index is valid JSON and each row resolves to `file` + `anchor`. | `index.json` | JSON parse; anchor presence |
| I-5 | A source is versioned and authoritative for its domain; obsolete/incorrect mappings are recorded. | `source/sources.md`, `README.md` | source/version/authority spot check |
| I-6 | Non-normative sections (validation leads, history) do not assert resolved work as pending or cite a closed external item as current evidence. | `target/profile.md` §4; `history/extraction.md` | status-column check against the fix log |

## Cells

| Invariant | Trigger class | Initial state | Result |
|---|---|---|---|
| I-1 | duplicate IDs | uncovered | settled: none |
| I-1 | missing/invalid source/status/kind/conformance/scope | uncovered | settled: fixed SD-4..SD-7 |
| I-1 | card with no vector | uncovered | settled: two exception kinds across three cards (GSSAPI encapsulation: S5-011/S5-034; HEXT2-003 sender prohibition); mirrored in `vectors_exception` since SD-27 |
| I-2 | undefined vector reference | uncovered | settled: none after regeneration |
| I-2 | orphan vector | uncovered | settled: restated by SD-22; every vector has an existing primary owner, and all 203 positive vectors are card-owned |
| I-3 | view/card contradiction | uncovered | settled: none |
| I-4 | invalid index / unresolved anchor | uncovered | settled: valid JSON, 403 requirement rows, 308 vector rows |
| I-5 | obsolete/incorrect source mapping | uncovered | settled: RFC 9462 and RFC 6844 issues recorded |
| I-6 | validation leads left stale after a fix phase | uncovered | settled: 1 finding (SD-21) |

## Findings

| ID | Invariant | Class | Severity | Finding | Locator | Source of truth | Fix | Status |
|---|---|---|---|---|---|---|---|---|
| SD-1 | I-5 | spec-gap | high | RFC 9460 (SVCB/HTTPS RDATA) was absent from `doc/`, so the HTTPS RR format had no authoritative source. | `doc/`, `internal/dnswire/caa_record.go` | RFC 9460 | Fetched `doc/rfc9460.txt` from rfc-editor.org; added S22. | closed |
| SD-2 | I-5 | spec-gap | medium | `DNS_RFC_INDEX.md` maps the HTTPS RR to RFC 9462 (DDR), not the SVCB/HTTPS format. | `DNS_RFC_INDEX.md:315` | RFC 9460 §2, §14 | Recorded in `source/sources.md`; S22 is the authority. | closed |
| SD-3 | I-5 | spec-gap | low | `caa_record.go` cites RFC 6844, which is obsolete. | `internal/dnswire/caa_record.go` | RFC 8659 | Added S21 (RFC 8659) as the authority. | closed |
| SD-4 | I-1 | spec-gap | medium | Two requirement rows contained literal `|` in the evidence text, breaking the table. | `model/requirements.md` S5-002, S5-005 | column integrity | Replaced the pipes with `/`. | closed |
| SD-5 | I-1 | spec-gap | medium | Six cards combined independent MUSTs (case preservation, base64 pin representation, raw-public-key indication, payload-size caching, DoQ forwarding ID, SVCB alias limit). | `model/requirements.md` | one statement per card | Split into R1035-036, R7858-019, R8310-015, R6891-013, R9250-019, R9460-005. | closed |
| SD-6 | I-1 | spec-gap | low | One card used `recommended` as a conformance class, which is outside the SPEC vocabulary. | `model/requirements.md` R8484-013 | `README.md` conformance vocabulary | Changed to `should`. | closed |
| SD-7 | I-1 | spec-gap | low | Five cards used `profile` as the `kind`; `profile` is a conformance class, not a kind. | `model/requirements.md` R7858-016, R8310-007, R8310-008, R8310-014, R9250-015 | `spec-model` kind set | Changed the kind to `behavior`; kept `profile` only in the conformance column where applicable. | closed |
| SD-8 | I-1 | spec-gap | medium | R4035-003 stated a client-observable AD meaning but quoted a server obligation. | `model/requirements.md` R4035-003 | RFC 4035 §3.2.3 | Restated the card as the server AD rule and set scope `server`. | closed |
| SD-9 | I-3 | ambiguity | low | N-DNS-003 (compression-pointer cycle) is a hardening consequence of the format, not an explicit RFC 1035 SHOULD/MUST. | `conformance/negative.md` N-DNS-003 | RFC 1035 §4.1.4 | Kept the negative case but marked it `hardening` in the note below; it is not counted as a source-conformance failure. | closed |
| SD-10 | I-3 | spec-gap | low | DoH/DoQ server-only requirements (GET/POST server support, freshness lifetime, address validation, server zone-transfer concurrency) are not target-mapped. | `README.md` scope | source role split | Recorded as out of scope; not leaked into client cards. | closed |
| SD-11 | I-3 | spec-gap | low | RFC 1928's GSSAPI support MUST is in scope, but the GSSAPI mechanism (RFC 1961/2743) is not implemented or specified. | `model/requirements.md` S5-008 | RFC 1928 §3 | Kept S5-008; marked the mechanism out of scope; the target map lists it as a validation lead. | closed |
| SD-12 | I-2 | spec-gap | low | The first index build exposed two undefined vector references caused by the compound-card split. | `index.json` | `conformance/vectors.md` | Regenerated the index after adding the vectors; all references resolve. | closed |
| SD-13 | I-5 | spec-gap | high | RFC 9220 was treated as a generic TCP CONNECT authority. RFC 9220 is Bootstrapping WebSockets with HTTP/3 and is the HTTP/3 adaptation of RFC 8441 Extended CONNECT. | `source/sources.md` S29 | RFC 9220 §3 | Split authority: S25/S26/S27 for plain CONNECT and S28/S29 for Extended CONNECT; recorded in README and source notes. | closed |
| SD-14 | I-5 | spec-gap | medium | draft-ietf-masque-connect-udp-listen-16 uses RFC 9651 Structured Fields, but RFC 8941 was the nearest available source. | `source/sources.md` S34 | RFC 9651 | Added S35 and stated that RFC 9651 obsoletes RFC 8941. | closed |
| SD-15 | I-3 | spec-gap | medium | The target map had no HTTP proxy server role, so HTTP server-scope cards would have been marked not-targeted by the generator. | `target/profile.md`, `spec_build.go` | README role split | Added the HTTP proxy server role and a source-based target rule: HTTP server cards map to T1, HTTP client-only cards are not target-mapped. | closed |
| SD-16 | I-1 | spec-gap | low | Several extension cards combined independent MUSTs (server/client CONNECT fields, Capsule status rules, CONNECT-UDP template rules, bind capsule rules). | `model/requirements.md` | one statement per card | Split HCON-008/009, HDG-019/020, CUDP-006/007, CUDP-009/010/011, CUDP-020/021/022, CUDP-023/024, CUDP-025/026, CUL-009/010/011, CUL-019/020/021, and CUL-024/025/026. | closed |
| SD-17 | I-3 | spec-gap | low | RFC 9298 defines an HTTP/1.1 Upgrade path in addition to the HTTP/2 and HTTP/3 Extended CONNECT paths. The target has no HTTP/1.1 proxy. | `README.md` scope | RFC 9298 §3.2-3.3 | Recorded HTTP/1.1 Upgrade as out of scope; only the HTTP/2 and HTTP/3 path is canonical. | closed |
| SD-18 | I-3 | ambiguity | low | SD-11 declared the GSSAPI mechanism out of scope but left S5-008 and S5-011 target-mapped, contradicting that decision. Product decision 2026-11-21: GSSAPI is out of target scope for Sawkins. | `index.json` S5-008/S5-011/S5-034; `README.md` scope; `target/profile.md` §4; `views/protocol/socks5.md` | product scope decision + `model/coverage.md` | Untargeted S5-008/S5-011/S5-034; README/profile/view/coverage updated; S5-008 stays canonical. | closed |
| SD-19 | I-1 | spec-gap | high | The target map marks every SOCKS5 server-scope card not-targeted (`not-targeted: server role`), but the target role is the SOCKS5 server. README says SOCKS5 server cards are target-mapped. The whole SOCKS5 request/reply/UDP surface is invisible to validation. | `index.json` S5-001..S5-006, S5-012..S5-033, SA-005, SA-006; `README.md` target mapping; `target/profile.md` §5 | `README.md` target mapping + `target/profile.md` §5 | Fixed 2026-11-21: 30 rows retargeted to T1 with their component (S5-001..006 -> proxy/negotiate; S5-012..018,021 -> proxy/request; S5-019,020,022..024 -> proxy/reply; S5-025..033 -> proxy/udp; SA-005/006 -> proxy/negotiate). GSSAPI rows excluded. Index revalidated. | closed |
| SD-20 | I-3 | spec-gap | low | R4035-001 (DO bit for a validating security-aware stub) was target-mapped although the target is a non-validating stub and DNSSEC validation is out of scope. | `index.json` R4035-001; `README.md` scope; `target/profile.md` §4/§5 | RFC 4035 §4.9.1 + README target scope | Fixed 2026-11-21: R4035-001 untargeted; README/profile note added; DO remains 0 by design. R4035-002 stays target-mapped (CD unset). | closed |
| SD-21 | I-6 | spec-gap | low | The §4 validation-lead table in `target/profile.md` was never refreshed after the fix phase: eight leads still describe defects that are fixed, one cites a closed context-manager item (D-3) as evidence that `dns_debug` is not applied, and one omitted the accepted connectionless-UDP decision. A validation session would re-investigate settled work. | `target/profile.md` §4; prior evidence column | fix log + `registers/defects.md` | Added a `Status` column: eight leads marked resolved with the mechanism, UDP-per-datagram marked accepted, GSSAPI excluded, DNSSEC decided, and the remaining HTTP/CONNECT-UDP leads open. `dns_debug` lead now says the knob is applied. Invariant I-6 added so the next extraction checks it. | closed |
| SD-22 | I-2 | spec-gap | medium | The closure rule in I-2 ("referenced by at least one card") contradicted the data: 47 negative and 17 trace vectors are cited by no card, and 244 cards omit vectors whose Requirements column cites them; the cell claimed "orphan vector settled: none". | `model/requirements.md` conventions; I-2 cell | the SPEC's own closure model | Restated I-2 (a vector is owned by exactly one primary requirement in `index.json`; a card lists the cases it owns and need not repeat every citing vector); added the closure convention to `model/requirements.md`; the probe checks owner/citation resolution. | closed |
| SD-23 | I-3, I-25 | spec-gap | low | R1035-034 (RFC 1035 §2.3.1) was target-mapped and listed in the dns view while the README scope declared only §2.3.3-4 and the coverage matrix had no row for it. | `model/requirements.md:101`; `README.md` scope; `model/coverage.md` | RFC 1035 §2.3.1 within the declared scope | Added §2.3.1 to the README scope; coverage row 25 now lists R1035-034. | closed |
| SD-24 | I-3 | spec-gap | low | The coverage `Source` column was not tied to the source inventory: row 32 labelled RFC 1034/2181 constructs as S3, no row was labelled S4, and row 52 used a composite `S14-S18` that is not a source ID. | `model/coverage.md:32,52` | `source/sources.md` | Row 32 relabelled S4 and narrowed to R1034-001 (the R2181 cards remain in row 36); row 52 lists S14/S15/S16/S17. | closed |
| SD-25 | I-3, I-26 | spec-gap | low | The interaction matrix had no row for three shared derived fields: header+extended RCODE, DoH Age vs TTL-0/MSB, and the 512-byte UDP limit vs an advertised EDNS payload size; the last had no card stating the advertised size is the maximum accepted response. | `model/interactions.md`; `model/requirements.md`; `conformance/vectors.md` | RFC 1035 §4.2.1; RFC 6891 §6.2.3; RFC 8484 §5.1 | Added three interaction rows; added R6891-014 with V-EDNS-PAYLOAD-3; updated coverage row 46 and `views/protocol/dns.md`; index rows added. | closed |
| SD-26 | I-3 | spec-gap | low | `model/domain.md` enumerated a state sequence without `closing` although a state rule moves a failure reply to `closing`. | `model/domain.md:21,58` | S5-022 | State list is now `reply -> {relay -> closed | closing -> closed}`. | closed |
| SD-27 | I-1 | polish | low | `index.json` could not represent a `none:` vector exception, so three cards appeared to have no vector. | `index.json`; `model/requirements.md` conventions | the card (source of truth) | Added `vectors_exception` to S5-011, S5-034, HEXT2-003 and documented the field in the requirements conventions. | closed |
| SD-28 | I-1 | spec-gap | low | Thirteen cards combined independently-failing obligations; three mixed `must` with `should` and six mixed the sender and receiver roles. | `model/requirements.md`; `index.json`; coverage/extraction/view ranges | one statement per card | Split nine cards: CUDP-018/CUDP-041, CUDP-022/CUDP-042, CUDP-036/CUDP-043, CUL-005/CUL-042, CUL-006/CUL-043, H2CON-006/H2CON-013, HDG-007/HDG-030, HDG-012/HDG-031, HDG-020/HDG-032; shared vectors cite both halves; ranges extended. Retained CUDP-003, CUDP-004, H3DG-002, HDG-003 (one role, one class, one failure outcome). | closed |
| SD-29 | I-3, I-25 | spec-gap | low | `R2308-005` (a cached negative response adds the cached SOA) was target-mapped to `dns/cache`, but it is a caching-responder obligation; the target returns IPs/errors and synthesizes no DNS message. | `index.json` R2308-005; `model/requirements.md` | target role split | Untargeted R2308-005; card scope corrected to `server`; coverage row 37 records the split. (T-9 F-98) | closed |
| SD-30 | I-3 | spec-gap | low | Nine `dns/wire` cards stated server, state, or policy obligations outside the declared format-only scope: R2181-004 (TC set), R2782-002 (SRV selection), R6891-004 (OPT cache), R6891-012/013/014 (payload policy), R7873-002 (cookie generation), R9460-004/005 (SVCB consumer behavior). | `index.json`; `target/profile.md` §2 | `README.md` scope | Untargeted each with a per-card reason; coverage rows annotate the split. (T-9 F-107) | closed |
| SD-31 | I-3 | spec-gap | low | `R1035-034` (preferred name syntax) was target-mapped although enforcing the advisory charset would reject legal non-preferred wire names; no target behavior depends on it. | `index.json` R1035-034 | RFC 1035 §2.3.1 advisory language | Untargeted; coverage row 25 records "advisory". (T-9 F-106) | closed |
| SD-32 | I-3 | spec-gap | low | Two vectors asserted policies the target does not use: V-DNS-NEG-4 pinned the negative-TTL cap at 3600 s while `cache_neg_ttl` defaults to 60 s; V-DOQ-PAD-1 pinned 1280 bytes while the target pads to 128. S5-024 said "listen address/port", which a wildcard bind satisfies literally. | `conformance/vectors.md`; `model/requirements.md` S5-024 | shipped defaults; RFC 9250 §5.4 | V-DNS-NEG-4 now says "configured limit (default 60 s)"; V-DOQ-PAD-1 says 128-byte block; S5-024 now requires a client-usable (non-unspecified) BND. (T-9 F-93/F-99/F-116) | closed |
| SD-33 | I-1 | spec-gap | low | Residual compound cards after SD-28: mixed conformance classes in R1035-020, R2308-005, R7766-015, R9250-018, R7830-001; independent obligations or role mixes in R2782-002, R7830-002, R9460-004, R1035-035, R9250-006, R9250-016. | `model/requirements.md` | one statement per card | Split 11 cards into 18 new cards: R1035-037/038, R2308-007/008, R7766-018, R9250-020..023, R7830-003..006, R2782-003..006, R9460-006; index, coverage, views, and interactions updated. (Campaign 6 F-117) | closed |
| SD-34 | I-1 | spec-gap | low | R2308-005 stated a cached NXT or SIG record "should" be added, but RFC 2308 §6 makes the cached NXT a MUST and only the SIG a SHOULD; the card's own evidence quoted "it MUST be added". | `model/requirements.md`; `doc/rfc2308.txt` §6 | RFC 2308 §6 | Split into R2308-005 (SOA MUST), R2308-007 (NXT MUST), R2308-008 (SIG SHOULD); V-DNS-NEG-5 exercises the cached authority set. (Campaign 6 F-118) | closed |
| SD-35 | I-35 | spec-gap | low | R2181-004 was untargeted as "server role" but its card scope was `both`, so the README target-mapping rule did not explain the untargeting. | `model/requirements.md` R2181-004; `index.json` | `README.md` target mapping | Set the card scope to `server`. (Campaign 6 F-119) | closed |
| SD-36 | I-29 | spec-gap | medium | Vector target applicability was inferred only from the primary owner, so target-owned vectors could assert untargeted obligations (V-DNS-NEG-1, V-EDNS-DO-1, V-EDNS-EXPIRE-1, V-DNS-RR-SVCB-3). | `conformance/vectors.md`; `index.json`; `target/profile.md` | target role split | Added a per-vector `target` field to all 313 vectors; set the four problem vectors to `[]` (protocol context) and added V-DNS-NEG-5, V-EDNS-DO-2, V-EDNS-EXPIRE-3, V-DNS-RR-SVCB-5 for the target-observable parts; documented in README, requirements conventions, and target §3. (Campaign 6 F-120) | closed |
| SD-37 | I-3 | spec-gap | low | `views/protocol/dns.md` claimed the client/resolver used R2308-005 (server) and R4035-001 (validating stub), both untargeted. | `views/protocol/dns.md` | card scope | Narrowed the citations to R2308-001..R2308-004/R2308-006 and R6891-010; added a protocol-context note. (Campaign 6 F-121) | closed |
| SD-38 | I-3 | polish | low | The DNS view requirement-index EDNS row omitted R6891-014 although the body cited it. | `views/protocol/dns.md` | index completeness | Added R6891-014 to the EDNS row. (Campaign 6 F-122) | closed |
| SD-39 | I-6 | polish | low | `history/extraction.md` still said "Final row: findings: none (row 8)" after row 9 was appended. | `history/extraction.md` | pass log | Updated the final-row statement to row 10 and added the Campaign 6 fix pass. (Campaign 6 F-123) | closed |

## Verdict

- Structural check: **pass** (431 requirement rows, 314 vector rows: 208 positive, 87 negative, 19 traces; 0 column errors, 0 duplicate
  IDs, 0 unresolved references, valid `index.json`).
- Canonical-definition check: **pass** after SD-4..SD-8, SD-13..SD-16, and SD-33..SD-34.
- Reference check: **pass**; every card has a vector or one of two exception kinds (three cards), and
  every vector resolves to an existing primary owner and to existing requirement IDs.
- Coverage check: **pass** for the declared scope; out-of-scope constructs are recorded in `README.md`.
- Conformance axes: **pass**; source conformance and target conformance are separate in
  `target/profile.md` §3.
- Interaction/precedence: **pass**; see `model/requirements.md` groups and `model/traces.md`. The
  main discriminators are the HTTP version, `:protocol`, the transport (R7766/R7858/R8484/R9250),
  the method (S5-004/S5-010), the Context ID, the cache key (R2308-001/R2308-002), and the split-card
  interactions added in SD-33 (UDP loss/reordering, retry scheduling, cached authority records, idle
  TCP, DoQ FIN/reuse/cancel, Padding, SRV selection, SVCB consumer).
- Staleness: **pass**; all sources are the local RFC/draft versions listed in `source/sources.md`.
- Non-normative currency (I-6): **pass** after SD-21; every validation lead carries a status, and no lead cites a closed external item as current evidence.
- `defect-search` spec pass: **closed** after three bounded passes (2026-11-21 extraction); reopened by
  Campaign 5 (four bounded passes, passes 3-4 clean) and closed again after SD-22..SD-28; Campaign 6
  (three bounded passes, passes 2-3 clean) closed with SD-33..SD-39.
- T-9 implementation validation (2026-11-21/22): **pass** after SD-29..SD-32; 11 cards untargeted.
- Campaign 6 fix phase: 431 requirements, 314 vectors; target map 372 targeted / 59 untargeted / 0 bad;
  per-vector `target` applicability recorded for every vector; no requirement or vector IDs removed.

Promotion is allowed. A later validation session may open implementation defects; those belong in
the project defect register, not in this SPEC ledger.

## Defect-search spec pass

**Input brief**

- `mode`: spec
- `scope`: every requirement/vector/view ID in `spec/index.json`; the role views; `conformance/`;
  `history/`.
- Trigger classes in scope: duplicate rules, dangling IDs, missing vectors, class/axis mismatches,
  source conflicts, index/anchor drift, obsolete source mapping.
- Out of scope: implementation defects (the validation session), security review, and code changes.
- `budget`: 3 bounded passes.
- `ledger`: this file.

**Bootstrap**

The invariants and cells are recorded above. The probe is a table parser that:
1. splits every `| <a id="...">` row and checks the expected column count;
2. checks ID uniqueness and allowed kind/conformance/scope/status vocabulary;
3. resolves every card vector against `conformance/vectors.md`, `negative.md`, and `traces.md`;
4. expands `A-001..A-005` ranges in trace rows to individual IDs;
5. checks every view/trace/negative ID against the index;
6. checks every card `source` against the S1..S37 source table;
7. normalizes statements and reports duplicate text;
8. parses every `index.json` as JSON.

**Pass 1** — probe output: `requirements=219 vectors=189 bad=0`, then the manual view/source/duplicate
checks. Finding: the canonical model contains DNS-server-scope cards while the README declared the
DNS server role out of scope; `index.json` target-mapped them to T1. This is a scope/axis failure
(I-3). Fix: the canonical model is protocol/standard (both endpoint obligations); `index.json` now
gives a DNS-server-scope card an empty `target` array and the component `not-targeted: server role`.
The README and `target/profile.md` §5 state the split. Re-run: **pass**.

**Pass 2** — probe output: `sources=24 requirements=219 vectors=189 bad=0`; no dangling IDs, no
duplicate statements, no unknown sources, no status mismatch, no range-only index rows. No new
in-scope root cause. **Closed.**

**Pass 3 — extension family** — probe output: `sources=37 requirements=403 vectors=308 bad=0`; the
source/prefix audit, duplicate-statement check, and view/trace closure pass. Finding: RFC 9220 was
mapped as a generic CONNECT authority and draft-16 lacked RFC 9651. Fixed by SD-13/SD-14; the
re-run is clean. **Closed.**

**Stop rule** — three consecutive bounded passes with zero new in-scope root causes after the scope fix.
Verdict: **closed**.


## Post-promotion re-validation (2026-11-24)

Trigger: a fresh `spec-reader` + `defect-search` (spec mode) pass over the promoted SPEC and the
current tree. Scope: `spec/index.json` structure, card/anchor/source/target resolution, the
previously divergent target-mapped cards, and the project gates. This is not a full 372-card
re-validation; it re-checks the structural registry and the T-9/Campaign fix surface.

Probe result: `requirements=431 targeted=372 untargeted=59 vectors=314 sources=37 views=3 targets=1`;
valid JSON; every requirement ID unique; every `file`+`anchor` resolves in `model/requirements.md`;
every source, vector, target, view, and top-level file resolves; no card lacks a vector or a written
`vectors_exception`; no `TBD`/`//?` in `model/`.

| ID | Invariant | Class | Severity | Finding | Locator | Source of truth | Fix | Status |
|---|---|---|---|---|---|---|---|---|
| SD-40 | I-2 | spec-gap | low | `V-EDNS-DO-2` and `V-EDNS-EXPIRE-3` (positive vectors added by SD-36) are owned by `R4035-001` / `R7314-002` in `index.json` but are absent from those cards' Vectors cells and requirement rows, so they are not card-owned. The SD-22 closure claim "all positive vectors are card-owned" no longer holds for these two. | `conformance/vectors.md:146,157`; `model/requirements.md:313,377`; `index.json` R4035-001/R7314-002 | index `requirement` ownership + SD-22 | Closed 2026-11-24: added `V-EDNS-EXPIRE-3` to R7314-002 and `V-EDNS-DO-2` to R4035-001 in both the card Vectors cell and the index `vectors` array. | closed |

SD-40 exact diff: `R7314-002` card `V-EDNS-EXPIRE-1` -> `V-EDNS-EXPIRE-1, V-EDNS-EXPIRE-3`; `R4035-001` card `V-EDNS-DO-1` -> `V-EDNS-DO-1, V-EDNS-DO-2`; both index rows gained the second ID. Distinguishing check: the probe rule "every positive vector is cited by at least one card" failed for these two before the change and passes after it (431 requirements, 314 vectors, 372/59 target map, 0 findings). No normative text changed.

Verdict: structural check **pass** after closing SD-40. No normative rule changed and the already-promoted
SPEC is unaffected. Implementation re-check is recorded in context-manager `registers/validation.md`;
`defect-search` verdict for the bounded scope is `incomplete` (full 372-card sweep not repeated).

