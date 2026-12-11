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
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html); do not track editor main
implicitly. Recheck publication and the decision below before implementation and before release.

| Rule or source | v0.1.1 | v0.2.0 mapping |
| --- | --- | --- |
| AAuth §§5.3.3, 11.2, 11.3, 11.4–11.5; Signature Keys draft 00 | JWT binds the Ed25519 public signing key; verifies configured issuer, discovery/key rotation, deadline, optional local revocation; GET only. | Reuse the proof pipeline; no relaxation of claim, key, token, clock or trust checks. Unsupported role/several schemes remain outside scope. |
| AAuth §§11.2.4 and 11.3.3.1; RFC 9421 §§2.1, 2.2, 2.5 | Covers method, authority, path, Signature-Key, plus query if present; no body components. | Same base plus signed digest and media type on POST. The two body fields are mandatory on specified body-bearing PS/AS/resource authorization or revocation endpoints, not all ordinary resource endpoints. This resource opts into them; advertise via `additional_signature_components` where the host exposes resource metadata; otherwise use `required_input` on covered-component failures. No new role. |
| RFC 9530 §2, RFC 9651 §§3.2, 3.3.5 | No digest verification. | Verify SHA-256 of message content, not transfer framing, parsed JSON or `Repr-Digest`. Parse one SHA-256 Byte Sequence; require exactly 32 decoded bytes; no unknown/other members or parameters in this profile. |
| AAuth §§11.3.3.2, 11.3.4.2 | Signature creation/expiry and JWT times checked; no replay claim. | Honor expiry and window; nonce remains optional. SDK deployment policy requires one shared atomic replay claim for POST using the draft tuple, with conservatively retained claims. |
| AAuth §11.3.1; [Protocol PR #23](https://github.com/openid/aauth-protocol/pull/23), [#5](https://github.com/openid/aauth-protocol/issues/5) and [#20](https://github.com/openid/aauth-protocol/issues/20) | Ed25519 only. Draft 00 requires Ed25519 implementation and recommends ES256; SDK explicitly does not claim the whole profile. | PR #23 was open on 2026-12-11, proposing ML-DSA-65/RS256 by role and key changes with token refresh. It is not an adopted spec. Keep Ed25519; make any new algorithm a separate reviewed decision with independent proof fixtures rather than bundling it into body handling. |

The review did not identify a newer published WG baseline. Editor activity is
not draft adoption. [Open PR #24](https://github.com/openid/aauth-protocol/pull/24)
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
  Use explicit accessors and redacted `inspect`/pretty-print; do not auto-serialize
  body, make an implicit hash, or log result inputs. Returning the bytes does not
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
  policy and application size/schema/authorization checks; middleware that
  bypasses that handoff is outside support.

## 4. Verification pipeline and error contract

1. Check profile, trusted metadata shape, type and limits before allocation/I/O.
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
3. Parse the singleton Content-Type, accept the bare ASCII case-insensitive
   media type `application/json` with surrounding HTTP OWS only, no parameters.
   For Content-Digest accept one `sha-256` member with a well-formed padded
   base64 Byte Sequence and no parameters; reject extras, raw duplicate members,
   unknowns and malformed values before any parser can lose ambiguity.
   This is a documented RFC-compatible subset, not claim of full SF acceptance.
4. Extract covered components through the existing strict envelope rules.
   For fields use [RFC 9421 §2.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.1)
   ordinary field values with edge HTTP OWS removed. Do not sign a digest parsed
   and reserialized, a lowercased media type, or body text instead of the field.
   No `;sf`, `;key`, trailers or added parameters in v0.2.0.
5. Compare the decoded 32-byte digest with SHA-256 of the owned snapshot using
   a fixed-length constant-time comparison. Perform cheap bounded checks before
   issuer network I/O. Verify the HTTP signature over those same fields with
   the verified JWT confirmation key and run existing expiry/revocation checks.
   A matching digest alone proves neither the signer nor the operation.
6. Claim replay slot after complete proof, then recheck time before returning.
   Only after all checks may the app see the identity and snapshot, authorize the
   action, parse this exact snapshot, and perform permitted business work.

Keep existing unsigned challenge and signed error shape on POST once input is
admitted. Missing coverage: `invalid_input` with `required_input`. Invalid
digest/digest mismatch and duplicate submission: typed local failure if useful,
neutral registered signature failure on the wire (401 `invalid_signature`);
no raw data or unexpected exception text. Over-limit/unsupported type/encoding
are request admission failures mapped by host to 413/415, not success or
authorization denial. Store/keys unavailable map to operational fail-closed
denial (host e.g. 503, no signature-error header or automatic replay).
Verified identity denied by the app: 403 without signature negotiation headers.
Host owns response mapping and does not use SDK results to bypass ingress limits.

## 5. Replay contract and application responsibility

Use the draft §11.3.4.2 tuple: verified confirmation-key RFC 7638 thumbprint,
signed `created`, optional nonce (absent represented as empty), method,
authority, path and query (absent represented as empty; present empty query
represented as `?`). Include versioned stable resource/trust namespace configured
at startup; use unambiguous length framing and a domain-separated SHA-256 encoding
for opaque keys. Do not include raw token, body, JWT ID, JWK `kid`, per-process
randomness or signature serialization. Normalize only as the validated signature
base does. Independent valid requests using the same key, second and target
without distinct nonces may conservatively collide, even for different bodies;
senders should supply a fresh nonce to avoid this, but absence is never itself
an error.

Host store callable interface: `claim(key:, expires_at:)` returns exactly
`:accepted`, `:duplicate`, or `:unavailable`; expires_at is integer Unix time,
an absolute minimum retention deadline, not client-provided TTL. One shared
atomic insert-if-absent must support all contenders, workers, and restarts in
one logical verifier deployment. Same namespace, window rules and relevant
scope must be used during rolling upgrades. Use a unique-key transaction
or equivalent durable operation; no check-then-set, inconsistent replica
reads, early eviction, or delete-on-failure. A deployment that loses or cannot
prove claim state must stay unavailable during recovery at least through its
maximum outstanding acceptance horizon; no memory fallback.

Keep existing inclusive 60-second `created` window. Minimum store deadline is
`created + 60 + 5 + 1` seconds: 5 seconds maximum allowed verifier/store wall-clock
difference under monitored synchronized deployment and one second to protect
the inclusive boundary. Do not shorten for token expiry: keeping claims longer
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
| Time and state | Deterministic real concurrent callers over shared store contract; one accepted, others duplicate; no claim on unverified request; adapter timeout/unknown cannot authorize; verified snapshot not released after slow expiry; future-window and inclusive deadline boundaries; same logical configuration across instances; adapter durability/failover only if actually tested. |
| Interop | Pin a reviewed independent signer or build an offline test-fixture signer from independent RFC primitives. Record version/commit, spec profile, canonical base, exact body bytes, synthetic key/digest and expected outcome. Confirm at least one independently generated valid POST accepted by Ruby. Test another verifier only if it exercises this exact profile; earlier Python GET fixtures do not prove POST or draft-00 SDK interop. |
| Toolchain and package | MRI 3.4.13 and 4.0.10; Docker runnable outside Rails with no outbound runtime networking. CI executes existing and new suites on both. Note exact release SHA, runtime deps/architecture, clean registry install, and do not claim real proxy, live issuer or production store coverage without testing them. |

## 7. Residual risks and decisions intentionally deferred

Prove ingress behavior on a named proxy/server before documenting production
support. No assurance for normalized request metadata, transformed bodies, live
issuer TLS interoperability or persistence on a store adapter not yet verified.
The fixed buffered subset may reject legitimate clients with other hash
representations or format parameters; negotiate future profiles separately based
on interoperability evidence, never by an implicit fallback. Cross-language
fixture and runtime evidence are implementation gates, not results of this design
PR. SHA-256 collision/integrity and Ed25519 trust depend on the stated cryptographic
and issuer model; logs and business retry safety remain host responsibilities.
