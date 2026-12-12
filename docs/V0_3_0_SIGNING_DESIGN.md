# v0.3.0 sender signing design

## Scope and governing specifications

Keep the published OpenID [AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
and [Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html)
baseline. Follow RFC 9421 for signature bases, RFC 9530 for content digests,
and RFC 9651 for Structured Fields. The supported profile is Agent Identity
Access for resource GET and opt-in JSON POST; not full draft conformance.
As checked on 2026-12-12 JST, [upstream PR #23](https://github.com/openid/aauth-protocol/pull/23)
is an open proposal (including RS256 and ML-DSA-65). Keep Ed25519 only, the
draft's required algorithm; ES256 is recommended but outside this profile.
Do not let wire hints select an algorithm. Keep the signing mechanism internal
rather than publishing an algorithm registry as a public API.

## API and ownership

`AAuth::Signer.new(authority:, private_key:, agent_token:, clock: nil)`.
Host supplies a local OpenSSL Ed25519 private key and an external AP-issued
compact JWT. One signer per canonical HTTPS authority and credential; rotate
by replacing it. No filesystem key loader, provider request, token minting,
refresh, network transport, redirects, retries, or negotiation of additional resource signature components in the SDK.
The caller controls credential provenance and is responsible for storage,
lifetime, and destination policy. Use only a configured HTTPS origin
with certificate and hostname validation and automatic redirects/retries disabled; do not derive it from user input.

`sign_request(method:, target:, body: nil)` returns an immutable request
snapshot exposing method, authority, raw target, lowercase header names, and
exact body bytes. Pass them unchanged to the HTTP client; verify where the
transport sends the snapshot, reject cross-origin redirects, do not re-encode
body/target/headers, do not release credentials or raw headers to logs. The
SDK does not send requests and cannot enforce the transport's behavior.
GET is bodyless; POST takes nonempty, unencoded JSON bytes labeled
application/json (the host owns JSON validation and serialization; signer does not parse, validate UTF-8 or normalize bytes).
The sender uses the receiver's body size default, raw origin-form bounds and
signed component sets; it refuses ambiguous targets starting with //.

Use a singleton label across Signature-Key, Signature-Input, Signature.
Cover method, authority, raw path, Signature-Key, and query when a question
mark occurs, including explicit empty query. POST additionally binds exact
Content-Type and Content-Digest (sha-256). This POST rule is deliberately
stricter than draft 00's generic resource POST coverage. Generate fresh
128-bit random nonce and Unix created for each signing operation; no alg,
keyid, or caller-provided nonce. A nonce does not itself prevent replay; the existing GET verifier does not deduplicate. Authentication is not application authorization.

## Local checks and errors

Bound parsing and signing inputs before allocation: compact token <=8192
bytes, target <=8192 bytes, body <=64 KiB. Reject malformed JWT segments,
duplicate JSON fields, unsupported algorithms/shapes, private JWK fields,
confirmation key mismatch, unsupported audience restrictions, and credentials
that are not currently usable (exp/nbf). Check lifetime before each signature and again before returning it. An injected clock must return integer Unix seconds. The sender parses only to check shape,
lifetime and key correspondence. It does not validate the AP issuer signature
and its local result never establishes identity. The receiver retains that
responsibility. Require a usable private key at construction; produce
bounded, redacted error codes without exposing inputs. Redact inspection and
disable ordinary object serialization of the signer and signed snapshot;
the application necessarily has access to the snapshot's visible headers.
Existing verification APIs and wire behavior remain unchanged.

## Acceptance gates

- Independent Python and Go signing/verifying of the overlapping profile
  in both directions, in addition to same-SDK round trips. Pin versions and
  distinguish independent code from usage of upstream SDKs.
- Ruby 3.4 and 4.0, existing receiver tests, clean installed candidate,
  documented Docker Agent-to-API GET/POST demo, and controlled TLS/proxy
  evidence without broad production claims.
- Review API/security design independently; review final implementation
  independently; resolve and re-review material findings.
- Merge verified PRs in order, record CI and remaining risks, and stage
  a reproducible Gem. No RubyGems publication without maintainer approval.

## Independent design review

Reviewed time and nonce behavior, transport ownership, snapshot custody,
profile scope, and credential confidentiality. Required clarifications are
incorporated above; implementation checks remain a separate gate.
