# AAuth Ruby v0.4.0 design: Rails adoption, external issuer and A2A

Status: draft for maintainer decision. No implementation, external enrollment,
live interoperability pass or release is asserted. Keep the core Rails-free.
Each of the three tracks has a separate acceptance decision.

## Baseline and decision

The supported profile remains Ed25519 Agent Identity Access from [AAuth Protocol
draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html) and [OpenID
Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html),
with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) and
[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) for the wire representation.
The SDK's signed content fields for ordinary JSON POST are a deliberate
profile restriction; not all resource POSTs are subject to that requirement in
draft 00. Checked upstream 2026-12-12: [PR #23](https://github.com/openid/aauth-protocol/pull/23)
is open and unmerged (head 548f207f9f189); it proposes RS256 for agent keys,
optional ML-DSA-65 for agents and different verifier requirements. Do not adopt
proposal-only algorithms or widen trust to make an example work. Recheck the
published baseline and proposal before each implementation PR and capture
changes separately from adoption work.

## 1. Rails example: verify at a narrow ingress, authorize in Rails

**First PR:** app-only synthetic example for one fixed-route, bodyless HTTPS
GET quote endpoint. No Rails dependency or framework adapter in the Gem, no
POST, no live issuer, no A2A. Keep a configured authority, one synthetic trusted
issuer and a fixed read-only action. Reuse the existing controlled HTTPS fixture
as the reference for exact request preservation, not as proof that arbitrary
Rack servers or deployments preserve it.

- Terminate TLS at a pinned ingress that can prove it saw the complete original
  header occurrence list and the exact origin-form target (path, first literal
  question mark, percent escape casing and query order included). A TCP
  passthrough hop is allowed; rewriting, decoding, divergent routing or
  fallback from a reconstructed Rack target is not. Bound request line,
  aggregate header bytes and field count before structural inspection; do not
  let library defaults silently truncate the raw list. Reject duplicate Host
  and each protected credential field case-insensitively before converting to a
  Hash; for POST similarly reject ambiguous content/digest/framing inputs.
  Absence and an explicit empty query are distinct at this boundary.
- Verify only the pinned method, origin and action. Require the single Host
  to match the configured HTTPS authority under the profile's canonicalization.
  Do not derive the authority from untrusted Forwarded/X-Forwarded-* values; reject method overrides, query or
  path rewriting and unrecognized routes. Do not reconstruct a target from
  `PATH_INFO`, parsed Rails params or a synthesized URI. A [generic Rack
  env](https://github.com/rack/rack/blob/main/SPEC.rdoc) does not attest that
  header occurrences survived its server. First evaluate the selected server
  API against this contract. If it cannot expose full provenance, reuse the
  existing guarded HTTPS endpoint as a local ingress and add a single
  non-public, restricted Unix socket handoff with a bounded snapshot envelope.
  Do not assert trusted provenance through an Internet-facing HTTP header.
  Bind the handoff to the exact method, authority, target and body and reject
  absent or invalid provenance; do not expose a bypass listener. If this
  boundary cannot be demonstrated, stop with a design/test-fixture finding
  rather than presenting portable Rails middleware as safe.
- Use a long-lived explicit `AAuth::Verifier` and strict issuer allowlist.
  Pass only the validated ingress inputs. On success use issuer and agent ID
  as the authentication result, then apply a local principal mapping and
  allowlist for the quote. The app owns permissions independently of any
  signature. On failure do not call the action or return identity; propagate
  only applicable protocol headers, distinguish bad credentials from temporary
  key-fetch failures, and never log tokens, signature fields or body bytes.

**GET acceptance:** real HTTPS through the chosen ingress, with verified TLS
and a clean installed supported Gem, on Ruby 3.4 and 4.0. Verify successful
signed GET with repeated/escaped query and absent/empty-query custody, report
unsigned challenge (401), correctly signed but disallowed principal (403),
and rejection before action for invalid credentials or ambiguous ingress
input. Confirm that unsupported methods, including POST, cannot reach the
example action. Document exact server versions, their topology, and a single
command to reproduce. Unit tests of the Rack view alone do not satisfy this
gate.

**Separate POST follow-up:** enable only after GET passes. Before Rack/Rails
parameter parsing, read a bounded nonempty unencoded JSON body once as
transfer-decoded exact octets; the app parses only the immutable
`verified_body` returned by `verify_post_request`, not a later reread,
`params` or re-serialized JSON. Enforce size, content type, framing and
singleton fields before verification. Do not accept compressed data,
trailers or unvetted proxy transforms. Restrict the HTTP route and resulting
business operation to the verified inputs; apply a consistent JSON parser
policy including UTF-8/schema and duplicate-key handling.

Use existing `PostProfile` with an app-owned shared atomic replay adapter.
Prefer PostgreSQL with a unique namespaced claim and a single atomic
insert-if-absent, committed before acceptance; duplicates and indeterminate
results fail closed. Use SDK expiry and clock-budget contract, including
cleanup only beyond the safe horizon; document schema, retention and outages.
Execute two independent app workers against the same store: one accepted
reservation only, still denied after reconnect, and store unavailable yields
no action and an operational error. A replay claim is not exactly-once
business effects; separately define app idempotency, transactions and recovery.
Versions/topologies not tested, HTTP/2 and L7 transformation remain unsupported
in the example.

## 2. External issuer: opt-in, separate from Rails and CI

Candidate: independent Rust [apd hosted development sandbox](https://agentprovider.dev/docs/sandbox.html),
documented open enrollment, short-lived test tokens, daily reset and Ed25519.
These are publisher descriptions, not proof of current endpoint reachability,
matching deployed code, compatible claims or successful enrollment.

1. First read its public metadata and documented JWKS over ordinary TLS,
   following the verifier's own DNS/TLS and discovery constraints. Confirm
   exact issuer, expected same-origin JWKS as a conservative test-specific
   allowlist (do not imply a generic same-origin rule), supported key identifiers and
   algorithms, deployed version if exposed and sandbox constraints. No
   redirects/proxy overrides/trust bypass to make a test pass. Log status,
   time and compatible field facts only, not raw JWTs or private keys.
2. Before either enrollment or sending requests that change external state,
   obtain maintainer authorization for this precise sandbox operation, check
   terms/rate expectations and use a one-off synthetic key/identity without
   credentials or personal data. Avoid provider reset boundaries and use a
   fresh short-lived token. Confirm the Ruby-supported token shape including
   correct `typ`, `dwk`, issuer/domain binding, `exp`, `cnf.jwk` and no
   unsupported `aud`. Keep mismatches as findings; do not alter verifier trust
   or use a local mocked transport to turn live incompatibility into success.
3. One read-only synthetic signed GET to a controlled Ruby resource is the
   acceptance path. Demonstrate that the normal verifier retrieves official
   metadata/JWKS, validates the issuer JWT and bound signature, and yields
   the expected verified issuer/agent, after which a separate local policy
   permits the harmless response. Record precise versions/time and redacted
   evidence; distinguish discovery-only, obtained token, and end-to-end PASS.
   Do not put availability or enrollment in required CI. A reverse Ruby-signed
   request to an independent test resource is a later optional gate and
   similarly needs approved target and scope.

If unavailable, permission not granted, or profile fails: report NOT_RUN or the
exact mismatch. Run a version-pinned independent local issuer with synthetic
credentials and normal controlled transport where feasible. Call this
independent local evidence, not external reachability, enrollment, or a live
issuer PASS. No production onboarding/issuer support is implied.

## 3. A2A example: protect one transport binding, leave Task semantics to A2A

Target one configured HTTPS [A2A 1.0.1](https://a2a-protocol.org/v1.0.1/specification/)
JSON-RPC endpoint after POST ingress and replay gates pass. Stable endpoint
and exact client JSON bytes are chosen before `AAuth::Signer` builds the
headers; the client sends the original method, authority, target, fields and
body with TLS verification and with automatic retries/redirects disabled.
Before A2A dispatch, verify with the admitted snapshot and pass only its
verified JSON bytes and the locally mapped principal to A2A. This is a
specific integration profile, not a new standard A2A security scheme,
custom Agent Card declaration, AAuth extension negotiation or replacement
for already required A2A credentials. Pin the A2A stack and selected binding.

AAuth authenticates the HTTP request and handles supported replay policy;
A2A owns Agent Cards, JSON-RPC schemas and errors, Message/Task/Artifact,
context, continuation and application-specific Task authorization. Apply
principal ownership on Task operations; do not infer it from a signed Task ID.
Preserve protocol error separation (HTTP/auth admission vs permitted JSON-RPC
request outcomes). No payment consent, streaming, push notifications, gRPC
or automatic business retry in this first example.

Acceptance: in controlled local setup a signed message produces an
input-required Task; a new correctly signed continuation from the authorized
principal uses the same Task ID, completes it, and retrieves the same
terminal state. An authenticated but unauthorized principal is refused; an
unsigned or replay-rejected transport request never reaches Task dispatch.
No other interoperability claims are implied.

## Compatibility: future GET wire error alignment

Recommend retaining v0.3.x GET `Signature-Error: error=invalid_issuer` and
POST `error=invalid_jwt` where the issuer is outside the configured trust
set. Both reject and local diagnostics remain `:invalid_issuer`. In the next
approved minor version, align GET's externally visible error to
`invalid_jwt` per [Protocol §11.3.4](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.3.4)
and [Signature Keys §10.2.1](https://openid.net/specs/openid-signature-keys-1_0-00.html#section-10.2.1).
Keep missing/mismatched discovery issuer metadata as separate diagnostics
and wire codes. In advance, document that clients consuming the legacy wire
value must accept either synonym for the trust-set rejection during mixed
deployments; they must never relax the reject decision. Update monitoring
filters and tests before upgrading. In v0.4 add a focused compatibility
test for both methods and no identity/verified body on rejection. Review
this independently as a wire compatibility change, not part of the
first Rails GET example PR.

## Recommended order and open decisions

1. Local Rails GET example and safe ingress proof; no Gem API changes.
2. One independently approved, optional live sandbox attempt in parallel
   after public discovery/profile review. Continue local work if blocked.
3. Shared-store Rails POST acceptance and separately reviewed GET wire-code
   migration; they need not share a PR.
4. A2A transport example only after the local POST boundary is proven.

Decide ingress/server and adapter choice from evidence, Rails/Ruby version pin,
store cleanup and topology constraints, sandbox terms and profile overlap,
and A2A binding/version before implementation. Each track should record actual
results and NOT_RUN checks separately. This draft authorizes none of those
implementations or publication actions.
