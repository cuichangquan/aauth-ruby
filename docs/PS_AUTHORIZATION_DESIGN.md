# PS Authorization Access (three-party) — v0.7 design

Historical design for v0.7.0. See the [release](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.7.0) and [bounded hosted test](../research/hosted_ps_070/README.md).
SDK baseline: `72fe9d0859a08d3c6005f62d5173a6a14b81f221`, published v0.6.0 behavior.
Values in the design are synthetic; no production Person Server or account is implied.

## Specification and scope

Use [AAuth Protocol 1.0 draft 00][protocol] and [OpenID Signature Keys 1.0 draft 00][keys].
On 2026-12-14 the published HTML SHA-256 values were, respectively,
`90eeeb4b3e061a94e57c21a2df0115b71a443ead0e7f3d79970cb89651768b9e`
and `82ed2b073999ef49ef889435518400413afd52ef1342a1381e1feb8320b14864`.
The moving editor snapshots observed (Protocol `9a92f167`, Signature Keys `e3d423f2`) are for watching changes, not a normative upgrade.
[Protocol PR #23](https://github.com/openid/aauth-protocol/pull/23) is a separate
unmerged algorithm proposal at review time. Keep Ed25519, canonical configured HTTPS, GET and JSON POST,
Ruby 3.4/4.0, and no new core runtime dependency. Reassess upstream before release.

v0.6 authenticates a directed person via Person Token. It deliberately does not
admit Auth Tokens, holds no operation grant and already validates the PS auth
endpoint in discovery metadata. Reuse strict signature/POST mechanics, endpoint
and polling primitives, exact trusted identifiers and shared issuer fetch budget;
do not rename or broaden the v0.6 public classes or allow Auth Token fallback
on identity routes. Use separate public PSAuthorization endpoints with private
shared verification and explicit expected token kind. Avoid extending the legacy
Verifier with options that silently change its default trust boundaries.

The three-party supported profile includes ordinary and step-up challenges;
PS approval and Resource-held delivery are separate. A dedicated proactive
authorization endpoint (§6.6) is optional and not needed for the first slice.
No AS/federation, RMA session exchange, managed missions, delegation or tenant/
account-specific profile, Resource-owned interactions, production PS, or live
orders/payments. Reject security-relevant claims/requirements outside profile rather
than dropping them to get a successful answer. List exact supported features at release.

## Wire contracts and verification ownership

| Reference | Design contract | Evidence required |
| --- | --- | --- |
| [§6.5–6.7][p65] | Issue a Resource Token only from a proven request's Person or PS-issued Auth Token, after app policy supplies intended scope. Preserve original request context. The optional proactive endpoint, if implemented, only accepts Person Token. Missing suitable credentials asks for Person Token; invalid proof is an authentication error. | 401 challenge before application dispatch; Resource-held 202; step-up links to the actual prior Auth Token. |
| [§6.7.1–3][p67] | Resource Token is `aa-resource+jwt`, `dwk=aauth-resource.json`, Resource issuer, exact PS audience, verified `ps` and `sub`, `presented_jti`, RFC 7638 `agent_jkt`, bounded `jti/iat/exp`, no `cnf`. Use ≤5 minutes as local policy; do not issue past presented proof expiry. Agent verifies Resource issuer and actual originating request, its own PS/key, presented subject and jti, expiry and the required scope bounds. The challenge JWT does not attest the original method, URI or body; correlate the authenticated HTTPS response with an immutable local request handle. The Resource pending record, not the JWT, binds a held invocation. | Independent Resource JWT and trusted Resource metadata/JWKS; valid challenge and normal credential isolation checks. |
| [§7.2][p72] | Agent signs JSON POST to the pre-established PS endpoint using its Agent Token and original compact `resource_token` and `presented_token`. PS validates Agent proof, Resource JWT and exact issuer/audience and presentation binding, including `jti`, `ps`, `sub`, key thumbprint and supported claims, before policy/consent. Only a positive PS policy result issues a grant. | Controlled independent issuer verifies recipient, source proofs, actual signed body, same origin and policy. |
| [§9.4][p94] | PS Auth Token: `aa-auth+jwt`, `dwk=aauth-person.json`, `iss=ps`, directed opaque `sub`, exact Resource `aud`, `cnf.jwk`, optional wire `scope`; require explicit nonempty scope in this opt-in Ruby profile. Auth TTL ≤1h and capped by Agent and presented credentials at issuance and Agent acceptance. Resource independently validates token lifetime, exact issuer/audience, key and signed request; it cannot attest issuer-only predecessor lifetimes. | Ruby and independent positive Ed25519 JWT/HTTP fixtures, GET/POST, explicit no-grant/missing-scope and app denial tests. |
| [§11.3–5][p113] and [Signature Keys][keys] | Use Signature-Key `jwt`, never bearer or `Authorization: AAuth`. Auth checks include singleton headers, strict structured fields/JSON, bounded inputs, duplicate rejection, configured authority and original target, HTTP signature coverage, digest of exact verified JSON bytes, and atomic POST replay admission. | Existing fixture/regressions plus new installed-Gem crossover with verified bytes. |
| [§11.12][p1112] | Verify revocation against trusted host state after HTTP proof, before returning permission evidence; recheck expiry after external calls. Require a bounded-authority observation with freshness evidence (source observation time and validity cutoff, or a documented equivalent direct check). A retrieved copy cannot make an old observation fresh, and replayed/older observations may not reverse a revocation. The host provides that trust/monotonic state, while the SDK checks freshness at its boundary. Per verified token kind and issuer/jti, stale/indeterminate/error returns unavailable. No stale cache fallback or signed revocation endpoint claim. | Revoked, expired and unavailable deny dispatch; boundary checked in tests separately from application outcome. |

An Auth Token is not interchangeable with Person Identity or a Resource-Managed
session, nor is it a payment mandate. Treat authenticated `(ps, sub)` as a local
lookup key, not global identity; a PS grant alone is not membership, data ownership
or permission to mutate. Match scope tokens literally by an app-defined mapping.
Per [§11.10][p1110], the same configured Resource scope registry supplies the
published `scope_descriptions` and issuance allowlist. This profile excludes
identity scopes. PS consent uses trusted Resource descriptions rather than Agent
prose and may narrow the requested scopes, never widen them. Both immediate and
polled token acceptance verify the subset and the same issuer, subject, key,
audience and lifetime constraints. Before protected dispatch, the application must
match or establish a local record for the verified pair, reject unknown product
scopes, and separately enforce data ownership. Never union previous and new grants
during step-up. The SDK should expose
only immutable identity/scopes/body evidence and time to the application.

Discovery is exact-identifier allowlist first, no redirect, no implicit trust
from claims or headers and no stale-key fallback. Keep distinct configured
Resource identifier (canonical issuer) and actual request origin (TLS deployment),
bounded cache/transport, and verify scope syntax before consuming trusted results.
Logs/errors discard compact JWTs, signature headers, subjects, raw bodies,
interaction codes and pending URLs; typed data has redacted representation.
Authentication failures, authenticated policy denial and operational checks
must remain distinguishable without echoing credentials or leaking private provenance.

## Public API direction (illustrative, not yet a contract)

- Proposed `AAuth::PSAuthorization::Resource#admit_request(method:, authority:, target:, headers:, body:, policy:)`
  is one authorization decision boundary, not two alternate methods over the same
  signed POST. Verify a typed Person or Auth proof and exact frozen body, claim
  the POST replay record once, then pass only immutable verified context to a
  side-effect-free host policy callback. The callback returns a typed deny,
  challenge-with-required-scopes, hold-with-required-scopes or allow decision.
  The SDK only accepts `allow(required_scopes:)` with a nonempty configured set
  and explicitly checks it is a subset of the verified Auth proof scope;
  no Person proof, invalid scopes, or unavailable check can do so. The callback
  must not dispatch business work. An issued challenge is owned by that verified
  request; no public constructor from caller-supplied subject, token ID or key.
  Recheck credential, signature and status observation freshness after the policy
  returns or storage waits, immediately before emitting an allow/challenge, taking
  a claim or returning stored data. The host dispatches only a returned authorized
  result using the verified body.
- `AAuth::PSAuthorization::Agent` uses credential/request handles tied to one
  configured PS, Resource and signing key. It accepts a scoped requirement for
  that exact exchange, gives a signed PS request to transport, and returns a new
  redacted credential or typed pending/denied state; signing against a different
  Resource or another Agent's credential is rejected. Starting status handling is
  not authority to resend an old request or switch hosts.
- Keep transport and application authorization outside core. Prefer a one-step API
  over an automatic loop so the caller controls deadline, consent UI, cancellation
  and retry decision. Avoid exposing token strings through error/status or implicit conversion.

## Three distinct continuation paths

1. **Resource 401 with Auth Token requirement:** no business dispatch occurred
   on the Resource. Validate the challenge and acquire the token. Expose an
   explicit resumable decision for exactly that original method/target/bytes with a
   fresh signature; no automatic signed POST replay on network ambiguity, 401 without
   authenticated challenge, or generic error. App still owns business idempotency.
2. **Resource 202 with Location:** hold original invocation; Agent performs fresh
   signed GETs at a validated same-origin URL, using Auth Token when obtained.
   Never send the original POST again. Bind a durable shared record to Resource,
   subject, key, immutable route and bytes, required scopes, an unguessable handle,
   and authorized completion identity. Only one verified poll may claim execution;
   keep its outcome keyed by verified Auth Token jti (namespaced by issuer and
   invocation) through Auth Token exp. The claim is global per invocation, not one claim per
   token. Record the completing jti against that invocation. On another valid
   presentation of the same token, return stored result only after current proof,
   revocation and local access policy checks. A different valid jti cannot resume
   or read the result of an already claimed invocation. Do not claim exactly-once across arbitrary external
   effects: host must commit a business update and recorded outcome together, or
   use idempotent recovery; an uncertain claim/outcome must not be re-dispatched.
   Final application 202 without Location is a result, not another poll.
3. **PS 202 with Location:** approval/acquisition state bound to Agent proof;
   sign polls with the Agent Token at the PS, not with Resource Auth Token. The
   browser interaction is separate; a short code only correlates a pending request
   and cannot approve one. In a controlled demo use authenticated fixture user
   session, at least 40 bits CSPRNG Crockford base32, one use, rate limit and bound
   to immutable identity, scope and expiry. Ordinary terminal outcome consumption
   and later 410 are distinct from Resource-held result retention. PS 202 without
   Location cannot produce a credential and is a protocol error; only the
   Resource application result uses terminal 202 without Location.

For polling, resolve Location against actual responding URL; validate same origin,
scheme and configuration each step, refuse redirects; no bearer forwarding across
origins. A 402 is unsupported and triggers no automatic payment. Use bounded deadlines/Retry-After (missing defaults to five seconds; a
429 adjusts the interval per draft), no sleeps inside core. Unknown status remains
pending; unknown requirements do not silently become satisfied. Explicitly model
step-up and scope ceilings from trusted host intent to avoid escalation. Verify
poller identity and proof on every status poll. The first profile may omit Resource
pre-Auth status responses; if supported, require the admitted original subject/key
under a still-valid presented credential, and never dispatch on that path. Without
the optional proactive endpoint, use fresh Person→challenge on authorized safe
flows when credentials need renewal; never silently replay business POST.

## Independent design review (2026-12-14)

Independent source/spec review raised three blocking design gaps: publish and
enforce the scope registry and grant subset, consume held execution once per
invocation (and re-authenticate any result read), and use one verified POST
admission and policy decision. The revised design resolves all three; reviewer
recheck found no new blocker to the **design PR**. The last two follow-through
items are explicit implementation tests: exact nonempty required-scope subset and
freshness after policy/storage waits. No implementation or release approval is
implied by this review.

## Verification and release gates

1. Independently review this design. Implement strict typed token/proof and Resource
   boundary first; then Agent exchange and PS polling; then durable held-Resource
   adapter and synthetic PS/demo (no deployed issuer). Do not declare the v0.7 gate
   met on 401-only support.
2. Implement independent deterministic *positive* Go wire fixtures with fixed
   public test input and scope, plus ordinary credential/status/policy unit contracts.
   Criteria: successful GET and exact UTF-8 JSON POST; explicitly refused absent/
   insufficient authorization, consent denial, expiry, revoked or unknown revocation,
   store failure, no protected effect and zero protected reads for rejected identities;
   test expired proof during policy and scope-insufficient allow. Verify an admitted
   POST yields one replay claim and decision, never
   duplicate policy dispatch. Verify scoped subset decisions, two valid grants
   racing one invocation, lost-delivery recovery, refusal to disclose retained
   results after revocation/expiry, and final application 202 without Location.
   Run existing v0.6 and earlier regression suites. Record executed vs not executed.
3. Independent Go candidate [aauth-go at ae3796e3](https://github.com/aauth-dev/aauth-go/commit/ae3796e3d77803aae5b542fb89aa96288d9c5190)
   advertises earlier draft -11. Static inspection finds Resource Token issue,
   Auth Token verification and Resource polling, but that pin does not implement
   final 202-without-Location semantics. First compare its wire on compatible
   Ed25519 fields on both directions and methods, not an exact-draft or hosted
   claim. Keep final 202 as an independent draft-derived fixture if crossover
   does not cover it. Distinguish existing Sidecat Person Identity result and
   future PS Authorization runtime evidence.
4. Docker Rails demo with HTTPS peer and host verification, synthetic order read
   via GET/POST and explicit local `orders:read`; non-owner or write remains denied.
   Audit the installed artifact on Ruby 3.4/4.0, review code/docs/package and exact
   main CI, and record archive SHA separately. [Release procedure](RELEASING.md)
   requires explicit maintainer approval and normal RubyGems MFA; do not tag or
   publish early. Hosted PS interop and app-specific/remote revocation/effect
   atomicity remain unverified unless genuinely exercised.

[protocol]: https://openid.net/specs/aauth-protocol-1_0-00.html
[keys]: https://openid.net/specs/openid-signature-keys-1_0-00.html
[p65]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-6.5
[p67]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-6.7
[p72]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-7.2
[p94]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.4
[p113]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.3
[p1110]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.10
[p1112]: https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.12
