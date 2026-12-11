# v0.2.0 design: authenticated POST message content

Status: design only, 2026-12-11. No API in this document ships in v0.1.1.
Target: independent Ruby resource-side SDK, not broad AAuth conformance.

## 1. Inputs and decisions

Baseline: published [v0.1.1](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.1.1),
`bef315fcc82c0235040eafe17c7b1b593d51760f`; planning base
`aa0beeffac7bb70fd3231ed8f84c45d0b39511e5` (PR #5 changed only docs and public
demo pin). No competing open PR or issue at kickoff. Read [P0 evidence](P0_REVIEW_2026-12-11.md).
Keep current trust allowlist, token claims, proof-of-possession, TLS discovery,
cache pacing, failure redaction, Ruby 3.4/4.0 and resource-only semantics.

| Decision | Selected scope and rationale |
| --- | --- |
| HTTP and body | Opt-in HTTPS POST, nonempty buffered JSON message content, signed `content-digest` and `content-type`, exactly one SHA-256 digest. No streaming, trailers, compression, multipart, proxy rewrite or inferred method. Sufficient for an independent end-to-end profile and tractable on Ruby/Rack. |
| Replay | Every enabled POST requires a shared host store implementing atomic claim; no off mode, in-memory production default, external client dependency or silent fallback. Existing GET unchanged. This is a narrower SDK policy, not a protocol MUST. |
| API | Add explicit POST entry point and result; do not change the GET method signature, result layout, defaults, or normal behaviors. Test both paths in every implementation step. |
| Algorithms | Ed25519 for JWT and request signing only. ES256 now adds an interop/maintenance matrix and is not required by draft 00. Wait on upstream algorithm direction; do not implement the competing proposal now. |
| Out of scope | Other methods, ecosystem adapters as runtime dependencies, signing SDK, full authorization/delegation, store drivers, business idempotency, live issuer claims, package release. |

## 2. Normative trace and current gaps

The [WG index](https://openid.net/wg/aauth/specifications/) showed published
[AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
and [Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html)
at lookup. Use these immutable published texts with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html),
[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html),
[RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html),
[RFC 9110 §6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.4) and
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) /
[RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html); do not track editor main
implicitly. Recheck publication and the decision below before implementation and before release.

| Rule or source | v0.1.1 | v0.2.0 mapping |
| --- | --- | --- |
| AAuth §§5.3.3, 11.2, 11.3, 11.4–11.5; Signature Keys draft 00 | JWT binds the Ed25519 public signing key; verifies configured issuer, discovery/key rotation, deadline, optional local revocation; GET only. | Reuse the proof pipeline; no relaxation of claim, key, token, clock or trust checks. Unsupported role/several schemes remain outside scope. |
| AAuth §§11.2.4 and 11.3.3.1; RFC 9421 §§2.1, 2.2, 2.5 | Covers method, authority, path, Signature-Key, plus query if present; no body components. | Same base plus signed digest and media type on POST. The two body fields are mandatory on specified body-bearing PS/AS/resource authorization or revocation endpoints, not all ordinary resource endpoints. This resource opts into them; advertise via `additional_signature_components` where the host exposes resource metadata; otherwise use `required_input` on covered-component failures. No new role. |
| RFC 9530 §2, RFC 9651 §§3.2, 3.3.5 | No digest verification. | Verify SHA-256 of message content, not transfer framing, parsed JSON or `Repr-Digest`. Parse one SHA-256 Byte Sequence; require exactly 32 decoded bytes; no unknown/other members or parameters in this profile. |
| AAuth §§11.3.3.2, 11.3.4.2 | Signature creation/expiry and JWT times checked; no replay claim. | Honor expiry and window; nonce remains optional. SDK deployment policy requires one shared atomic replay claim for POST using the draft tuple extended with the verified content digest, with conservatively retained claims. |
| AAuth §11.3.1; [Protocol PR #23](https://github.com/openid/aauth-protocol/pull/23), [#5](https://github.com/openid/aauth-protocol/issues/5) and [#20](https://github.com/openid/aauth-protocol/issues/20) | Ed25519 only. Draft 00 requires Ed25519 implementation and recommends ES256; SDK explicitly does not claim the whole profile. | PR #23 was open on 2026-12-11, proposing ML-DSA-65/RS256 by role and key changes with token refresh. It is not an adopted spec. Keep Ed25519; make any new algorithm a separate reviewed decision with independent proof fixtures rather than bundling it into body handling. |

The review did not identify a newer published WG baseline. The WG texts
transition from the contributed IETF Protocol -11 / Signature Keys -09
lineage (Protocol also incorporates -12 editor changes); registry identifiers
and several other details changed, so older library versions are evidence
only for pinned overlapping behavior. Editor activity is not draft adoption. [Open PR #24](https://github.com/openid/aauth-protocol/pull/24)
proposes a publication-side JWKS grease entry; keep v0.1.1's mixed-JWKS
regression rather than broadening supported algorithms. [Issue #21](https://github.com/openid/aauth-protocol/issues/21)
concerns signer algorithm selection, not this receiver feature.

**Interoperability candidates (source or documentation only).**
[Python aauth 0.6.0](https://pypi.org/project/aauth/0.6.0/) documents
digest verification and opt-in covered fields for requests with bodies against
the previous contributed draft -11. [Go aauth-go v0.3.0](https://pkg.go.dev/github.com/aauth-dev/aauth-go@v0.3.0#SignRequest)
documents digest generation from a body and explicit covered-field selection;
its [coverage matrix](https://github.com/aauth-dev/aauth-go#protocol-coverage)
names draft -11 and Signature Keys -09. Use both as overlap fixture candidates
and pin actual source/media hashes before use. Cross-check that generated
Agent Token type/claims, key binding, and header serialization match the
pinned draft-00 profile before treating the fixture as compatible. The
[WG listing](https://github.com/openid/aauth/blob/main/resources.md#implementations)
is discovery evidence, not proof of POST support or current interoperability.

Distinguish content hash (SHA-256) from signature algorithm (Ed25519). Do not
read the latter from the HTTP `alg` hint or derive an issuer from request host.
Retain strict signed component membership and uniqueness; `content-length` and
other metadata are not signature components of this profile.

## 3. API and trust boundary

Design sketch, not paste-ready integration code:

```ruby
profile = AAuth::PostProfile.new(
  replay_store: shared_store,
  replay_namespace: "my-api-agent-identity-post-v1",
  max_body_bytes: 65_536
)
verifier = AAuth::Verifier.new(trusted_issuers: [issuer], post: profile)
result = verifier.verify_post_request(
  method: request_method, authority: canonical_authority,
  target: raw_origin_form_target, headers: validated_headers, body: received_bytes
)
# On result.success?, check app authorization before use.
# Apply business policy and process only result.verified_body.
```

- `post: nil` default disables POST; `verify_request(...)` remains GET-only
  even when a POST profile is configured. New `verify_post_request` requires
  an actual exact `POST` method from trusted ingress, not a constant masking
  the effective method. Reject invalid profile configuration at startup.
  Share private verification steps through fixed method policies, not
  arbitrary caller-selected coverage rules or allowed-method lists.
- `AAuth::PostResult` is a separate frozen value with `success?`, `error`,
  `response_headers`, `issuer`, `agent_id`, `verified_body`, `content_type`.
  Identity and content are nil on all failures; on success bytes are a frozen
  binary snapshot and media type is the validated canonical `application/json`.
  Use a small frozen class with explicit accessors and frozen nested metadata.
  Redact `inspect`/pretty-print; do not provide automatic serialization, a
  generated `to_h`, or pattern deconstruction that exposes body bytes. Do not
  log result inputs or pass results to generic serializers. Returning the bytes does not
  authorize a command and does not validate a JSON schema.
- The trusted HTTPS ingress authenticates effective authority/configuration,
  supplies the exact effective method/raw target and the de-framed message content,
  and rejects ambiguous framing/duplicate fields before they become a Ruby Hash.
  Values for Signature-Key, Signature-Input, Signature, Content-Type and
  Content-Digest must be individual validated singletons; reject case-folded
  duplicate Hash keys as defense in depth. No Content-Encoding (even an explicit
  identity value), digest trailers, unfolded controls, forwarding-header-based
  authority, path normalization, or method override. Ordinary Hashes cannot
  prove absence of duplicated lines the server already coalesced.
- The Rack/Rails example must demonstrate bounded binary capture of
  `rack.input` before any body parser or wrapper can read/transform it. Require
  trusted raw-target and singleton/encoding evidence from that server/proxy;
  [Rack SPEC](https://github.com/rack/rack/blob/main/SPEC.rdoc) alone does not
  guarantee all raw wire metadata. Never substitute a reconstructed route, Rails
  params, or a reserialized JSON body. If the contract cannot be met, don't enable
  POST. After success parse only `verified_body`, once, with a fixed UTF-8 JSON
  policy (reject invalid UTF-8 and duplicate members in the reference example)
  shared by authorization, schema validation and execution. Routing and all inputs
  that can change resource, tenant, operation, preconditions, policy, parser, or
  idempotency must agree with verified method, authority and exact target, derive
  from the verified bytes, or come from explicitly trusted fixed policy or
  independently authenticated context. Unsigned method or route overrides,
  Idempotency-Key, If-Match, cookies or forwarded metadata cannot silently
  choose protected semantics; put any business operation ID inside verified JSON.
  A host may authorize after checking route and verified identity, then apply
  payload-dependent policy to the single parsed snapshot before execution.
  Middleware that bypasses that handoff is outside support.

## 4. Verification pipeline and error contract

1. Check profile, trusted metadata shape, type and limits before allocation/I/O.
   Reuse existing 8,192-byte target, 256 header entries, and 16,384-byte
   credential-field ceilings; cap Content-Type and Content-Digest at 256 bytes
   each before copying or parsing. Header names and security-sensitive values
   must be ASCII and valid for their grammar; retain header provenance.
   Host caps the stream before buffering, reads at most limit + 1, and treats
   premature end or framing/size mismatch as denial. Default body cap 64 KiB;
   explicit lower or higher bounded cap up to 1 MiB. Reject nil/empty, IO,
   non-String, oversize, unsupported type and all encoded bodies. Do not rely
   on client Content-Length or consult an application parser.
2. Make one owned binary copy of the accepted message content and freeze it.
   Copy/freeze bounded security-relevant header values and target too; recheck
   snapshot lengths before use. Caller must not mutate inputs during intake.
   Preserve octets after HTTP framing removal, before entity transformations:
   no transcoding, decompression, whitespace edits or normalization.
3. If present, parse the singleton Content-Type: bare ASCII case-insensitive
   `application/json`, edge HTTP OWS (SP/HTAB) only, no parameters. Reject other
   control bytes before deriving any field value. If all three credential headers
   are absent, first require a supported Content-Type and return the existing
   Agent Token challenge on otherwise admitted input, even without a digest. Partial or malformed credentials never fall
   through to an unsigned challenge; retain existing signed-input errors.
4. Validate coverage before digest interpretation: both body fields must be
   present and covered exactly once. For POST require signed `@query` iff the
   raw target contains a query delimiter, including a literal trailing `?`;
   reject `@query` on a delimiter-free target. This makes absent vs empty
   distinct through the signed component list even though both can serialize
   as `?` under [RFC 9421 §2.2.7](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.2.7).
   Use the same selected Signature-Input and frozen target for proof and key
   derivation. Map missing/extra query coverage to `:invalid_input` and compute
   `required_input` for that target. This is a strict local subset; GET is unchanged.
5. For Content-Digest accept one `sha-256` member with a well-formed padded
   base64 Byte Sequence and no parameters; reject extras, raw duplicate members,
   unknowns and malformed values before any parser can lose ambiguity.
   This is a documented RFC-compatible subset, not a claim of full SF acceptance.
   For the signature base use [RFC 9421 §2.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.1)
   ordinary field values with edge SP/HTAB removed. Do not sign a digest parsed
   and reserialized, a lowercased media type, or body text instead of the field.
   No `;sf`, `;key`, trailers or added parameters in v0.2.0.
6. Compare the decoded 32-byte digest with SHA-256 of the owned snapshot using
   a fixed-length constant-time comparison. Perform cheap bounded checks before
   issuer network I/O. Verify the HTTP signature over those same fields with
   the verified JWT confirmation key and run existing expiry/revocation checks.
   A matching digest alone proves neither the signer nor the operation.
7. Recheck freshness immediately before the replay claim and after it completes.
   Only after all checks may the app see identity and snapshot, authorize and
   perform permitted business work using just that snapshot.

| POST outcome | Proposed local result and host behavior |
| --- | --- |
| Configuration absent | `:post_disabled`, no identity or headers. Endpoint stays disabled; host owns routing response. |
| Wrong method / malformed application input | Existing `:unsupported_request` or `:invalid_input` as appropriate; invalid framing rejected by ingress (400), never challenge malformed credentials. |
| Body exceeds limit / unsupported media or coding | `:payload_too_large` (413) / `:unsupported_media_type` (415), no signature or key I/O. Nil/empty body is unsupported in this profile (400). |
| Otherwise admitted unsigned POST | `:challenge`, 401 `AAuth-Requirement: requirement=agent-token`, no key or store I/O. |
| Signed but body field missing or its coverage missing | `:invalid_input`, 401 with registered `required_input`, before digest semantics and key/store I/O. |
| Signed body field invalid or digest mismatch | `:invalid_signature`, registered 401 error; no raw data or exception text. A syntactically unsupported Content-Type is still an admission error. |
| Accepted proof duplicate | `:replay_detected`, registered generic 401 `invalid_signature` on the wire, not a new protocol error. |
| Store or keys unavailable | `:replay_unavailable` or existing `:key_unavailable`, operational denial (e.g. 503), no signature-error header or automatic replay. |
| Successful proof, host denies action | 403 without negotiation headers; cannot use proof as application authorization. |

Preserve remaining ordinary signature negotiation and JWT errors. Host owns
response mapping, ingress limits and app authorization.

## 5. Replay contract and application responsibility

Use the draft §11.3.4.2 tuple plus the **verified 32-byte content digest**
as an explicit local POST extension, not a standards requirement: verified
confirmation-key RFC 7638 thumbprint ([RFC 8037 §2 and Appendix A.3](https://www.rfc-editor.org/rfc/rfc8037.html#section-2):
use OKP `crv`, `kty`, `x` only), signed `created`, optional nonce (absent
represented as empty), method, authority, path and query (absent empty, present
empty `?`), and that verified digest. Include a versioned stable resource/trust
namespace configured at startup (1–128 printable, non-space ASCII bytes). Use unambiguous
byte length framing (32-bit big-endian length then bytes per field) and
domain-separated SHA-256 for opaque keys. Use normalized signature-base values
and integer creation time in canonical decimal form. Do not include raw token,
raw body, JWT ID, JWK `kid`, per-process randomness or signature serialization.
Two independently signed requests with different bodies in the same second do
not collide; same-body same-tuple requests can conservatively collide even when
tokens rotate. Senders should supply different nonces to avoid this, but absence
is never itself an error. This deduplicates proofs, not business-operation identity.

Host store callable interface: `claim(key:, expires_at:)` returns exactly
`:accepted`, `:duplicate`, or `:unavailable`; expires_at is integer Unix time,
an absolute minimum retention deadline, not client-provided TTL. One shared
atomic insert-if-absent must support all contenders, workers, and restarts in
one logical verifier deployment. Same namespace, window rules and relevant
scope must be used during rolling upgrades. Do not mix key formats for one
protected endpoint: fence the old rollout and drain its acceptance horizon
before activating a changed namespace or format. Use a unique-key transaction
or equivalent durable operation; no check-then-set, inconsistent replica
reads, early eviction, or delete-on-failure. A deployment that loses or cannot
prove claim state must stay unavailable during recovery at least through its
maximum outstanding acceptance horizon, measured only after fencing or
quiescing every pre-recovery in-flight claim across the deployment. Stay
unavailable while claim continuity or clock correctness is unknown; no memory
fallback. The store cannot return `:accepted` for a reservation that is not
durably committed and visible to all contenders.

Keep existing inclusive 60-second `created` window. Minimum store deadline is
`created + 60 + 5 + 1` seconds: 5 seconds maximum allowed verifier/store wall-clock
difference under monitored synchronized deployment and one second to protect
the inclusive boundary. This budget is verifier-to-store, not five seconds independently per clock. Do not shorten for token expiry: keeping claims longer
is safe, and simplifying retention protects mixed deployments. At admission the
horizon is at most 126 seconds relative to verifier time; the store may retain
longer. Host must monitor time stability, pause on uncontrolled drift or time
jumps, and keep claims if a deadline is uncertain. If the accepted reservation
finishes after valid proof times, deny and leave it recorded.

Bound store calls and capacity in the adapter. Unknown return, timeout,
indeterminate commit, clock-safety violation, capacity limit and store errors
fail closed; no automatic retry or undo, no identity/body exposure. Only one
claim admits a duplicate proof to the app even when two instances verify it at
once; a claim before app rejection or business crash stays consumed. A new
signature can represent the same business operation. Host authorization,
atomic business idempotency/transactions, durable result recovery, reconciliation,
and retry semantics are separate; no exactly-once guarantee from the Gem.
For implementation evidence, use a reference host adapter in an isolated
PostgreSQL test setup (test/example dependency only): atomic insert with a
unique key, positive verdict only after commit, cleanup no earlier than the
deadline, and two independently running verifier instances. A single-primary
test is not evidence for production replication, failover, retention or
disaster recovery; operators must validate their actual durability guarantees.

## 6. Implementation order and verification gates

1. Extract fixed method policy + covered-component calculation, add bounded
   admission and immutable proof snapshot behind opt-in API. Preserve full
   existing GET suite and caller shape; no POST success until all POST gates exist.
2. Implement Content-Digest parsing/comparison and POST signature input using
   the same snapshot; wire typed failures and redaction; add no new runtime
   dependency unless a separate review justifies it.
3. Add replay store contract, synchronized deterministic tests, and the host
   integration example (including recovery/clock checks and no early eviction).
4. Review final implementation independently. Record verifiable evidence and
   recheck upstream; do not implement ES256 or publish in this design phase.
5. In the release phase, verify candidate reproducibility, run installed exact
   candidate outside checkout and then independently fetch SHA-matching
   RubyGems archive after owner-approved publication; candidate and registry
   evidence must never be conflated.

| Gate | Planned assertions / evidence |
| --- | --- |
| Bytes and API | Independent fixtures for UTF-8 bytes, whitespace and field case/OWS, exact cap and cap+1, raw query ordering, unchanged existing GET, no body/identity on failure, redacted output. Controlled unit checks for digest/header/coverage admission, invalid input, expiry, unsupported encodings and snapshot ownership. |
| Time and state | Deterministic real concurrent callers over shared store contract; one accepted, others duplicate; no claim on unverified request; adapter timeout/unknown cannot authorize; verified snapshot not released after slow expiry; future-window and inclusive deadline boundaries; distinct verified bodies in the same second each accepted, same verified body and tuple rejected across workers; signed coverage distinguishes absent vs empty query; same logical configuration across instances; adapter durability/failover only if actually tested. |
| Interop | Pin a reviewed independent signer or build an offline test-fixture signer from independent RFC primitives. Record version/commit, spec profile, canonical base, exact body bytes, synthetic key/digest and expected outcome. Confirm at least one independently generated valid POST accepted by Ruby. Test another verifier only if it exercises this exact profile; earlier Python GET fixtures do not prove POST or draft-00 SDK interop. |
| Toolchain and package | MRI 3.4.13 and 4.0.10; Docker runnable outside Rails with no outbound runtime networking. CI executes existing and new suites on both. Note exact release SHA, runtime deps/architecture, clean registry install, and do not claim real proxy, live issuer or production store coverage without testing them. |

## 7. Design-only feasibility check

A throwaway script used [RFC 9530 Appendix B.1](https://www.rfc-editor.org/rfc/rfc9530.html#appendix-B.1)
as a benign published known-answer vector. In Docker Linux ARM64, Ruby
3.4.13 and 4.0.10 each passed: exact 19 JSON octets including LF in a frozen
binary snapshot, fast-sfv 0.2.1 parsed a 32-byte Byte Sequence with no
parameters, and OpenSSL's fixed-length comparison matched SHA-256. Containers
ran with no runtime network. This is not a POST verifier, adapter test,
interoperability result or new runtime dependency.

## 8. Independent review and disposition

Two reviewers independent of the design author checked immutable first-pass
revision `23b887fbf5f30187ade14447b5f189971c8daaa5`, separately for specification/API
and security/integration. Tracked findings and dispositions:

| Finding | Design disposition |
| --- | --- |
| Signed bytes alone do not authenticate unsigned controls or dispatch | Section 3 requires route and protected semantics bound to verified inputs or trusted policy, with one strict JSON interpretation and provenance gates. |
| Incomplete/overbroad error precedence | Section 4 preserves the unsigned challenge on admitted POST without requiring digest first, distinguishes partial credentials, and fixes typed errors / no I/O gates. |
| Replay deadline during slow calls, unsafe recovery, equivalent target ambiguity | Sections 4–5 require pre/post-claim time checks, fencing plus drain on state loss or format changes, and a POST-specific absent/empty query coverage contract. |
| Different bodies can share one draft example replay tuple | Section 5 adds the verified binary digest as a local key component, and section 6 tests both legitimate distinct bodies and duplicate denial. |
| API inspection and custody | Explicit, immutable metadata and body accessor; redaction without claiming secrecy under arbitrary serialization. |

Both reviewers rechecked the corrected design revision
`01ae775161b8f77ae5472fd1f1a81a500b86f9b4`. Their review is about readiness
to implement: ingress compatibility, store behavior, real cross-language
fixtures and the finished implementation remain unverified release gates.

## 9. Residual risks and decisions intentionally deferred

Prove ingress behavior on a named proxy/server before documenting production
support. No assurance for normalized request metadata, transformed bodies, live
issuer TLS interoperability or persistence on a store adapter not yet verified.
The fixed buffered subset may reject legitimate clients with other hash
representations or format parameters; negotiate future profiles separately based
on interoperability evidence, never by an implicit fallback. Cross-language
fixture and runtime evidence are implementation gates, not results of this design
PR. SHA-256 collision/integrity and Ed25519 trust depend on the stated cryptographic
and issuer model; logs and business retry safety remain host responsibilities.
