# Federated Authorization Access: v0.8 design and release gates

Status: design reviewed on 2026-12-15; not a claim of implementation or conformance.
Baseline: Ruby v0.7.0, main `fa2f5a0`. Wire baseline:
[OpenID AAuth draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
and [OpenID Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html).
Protocol HTML SHA-256 (2026-12-15):
`90eeeb4b3e061a94e57c21a2df0115b71a443ead0e7f3d79970cb89651768b9e`.
Use Ed25519 and explicit scopes. [Protocol #23](https://github.com/openid/aauth-protocol/pull/23),
[#24](https://github.com/openid/aauth-protocol/pull/24),
[#32](https://github.com/openid/aauth-protocol/pull/32), and
[Signature Keys #55](https://github.com/openid/signature-keys/pull/55) are proposals,
not this release's wire contract.

## Profile and roles

The four-party mode is opt-in. It adds generation and verification primitives,
not user accounts, consent UI, durable policy state, billing or production PS/AS
servers. The draft permits more than this initial profile. Explicitly reject
unsupported tenant, mission, sub-agent and upstream chain flows rather than
silently discarding them. In signed token-request bodies, reject unsupported
`account`, `login_hint`, `prompt` and caller-supplied `interaction` fields;
use only the documented requirement responses for interaction. Do not infer
account-wide or default-scope grants. Fail closed on an unsupported known
authority-bearing claim, and do not infer identity from privacy attributes. No automatic business POST retry. Resource-held invocations are outside this
four-party profile; this does not remove the separate v0.7 three-party mode.

| Boundary | Wire rules and defensive constraints |
| --- | --- |
| Agent → Resource | Same exact-wire GET / UTF-8 JSON POST profile as v0.7. Initially Person Token; a valid Auth Token issued by this Resource's selected AS may also initiate a step-up. Verify token and HTTP signature, revocation freshness and POST replay before calling policy. No full operation approval from token validity alone. |
| Resource → Agent | Challenge only on a verified request and Host-selected declared scopes. Issue short-lived Resource Token with `iss=Resource`, `aud=AS`, `ps=verified PS`, directed `sub`, exact `presented_jti` and agent RFC 7638 thumbprint. Publish Resource metadata and JWKS. AS trust is configured out of band. |
| Agent → PS | Sign with the Agent Token; send the Resource Token and exact presented Person or prior Auth Token. PS independently verifies this request, exact Resource/AS trust and presentation binding before deriving its outgoing request. |
| PS → AS | Signed JSON POST with PS key (`jwks_uri`, exact PS issuer as `id`, `dwk=aauth-person.json`). Sign body integrity and actual request target. Body is `resource_token`, `agent_token`, `presented_token`. Never trust the PS transport key as the agent's signing key. |
| AS evaluation | Verify enrolled PS transport, exact enrolled Resource issuer and AS audience, independently validate the AP Agent Token without granting trust from its unverified issuer, and verify the presented token with the correct role and issuer (a prior Auth Token in this step-up came from this exact AS). Require directed subject, PS, Resource audience, exact JTI and key binding. Check status before policy and issuance. The Host policy supplies explicit allowed scope subset; deny otherwise. |
| AS → PS → Agent | AS JWT uses `aa-auth+jwt`, AS role discovery, `iss=AS`, `aud=Resource`, `ps=PS`, directed `sub`, agent `cnf.jwk`, unique JTI and grant scope. Expiry cannot exceed the relevant Agent Token and presented token or draft maximum. PS checks independently before delivery; Agent also validates pinned AS signature and same exchange bindings. |
| Agent → Resource | Present Auth Token in Signature-Key; sign with agent key. Exact trusted AS and PS, Request/Token binding, revocation and application policy are all required. The user identity key is `(ps, sub)`, never `(iss, sub)` or plain sub. |

Normative anchors:
[Resource Token §6.7](https://openid.net/specs/aauth-protocol-1_0-00.html#section-6.7),
[PS exchange §7.2](https://openid.net/specs/aauth-protocol-1_0-00.html#section-7.2),
[AS exchange §9.1](https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.1),
[trust §9.3](https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.3),
[Auth Token §9.4](https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.4),
[wire primitives §11](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11).

## Implementation approach and proposed API

Prefer an explicit `AAuth::FederatedAuthorization` namespace, not a flag that
changes the meaning of v0.7 credentials. Extract narrow **internal** wire
helpers only where identical security invariants apply; do not change default
3-party trusted issuer selection. Separate trusted Resource, PS, AS and AP
resolvers and their role metadata. Use exact configured identifiers, bounded
key budgets, same-origin metadata endpoints/pending URLs, guarded TLS, no
redirect/proxy for SDK discovery. Cache fetch floor is one minute per canonical
issuer; key selection requires a unique usable kid. Resolver hooks are trusted
Host adapters, not unrestricted inbound fetchers. Request wire snapshots
cover @method, @authority, @path, signature-key, @query when present and
Content-Digest on a body; this JSON profile also signs Content-Type and verifies
both over the exact received bytes. Enforce created/expires windows.

- Resource: `admit_request` takes actual method/authority/target, singleton
  headers, immutable wire body and Host decision; returns proof/evidence only
  after all checks. Signing a challenge and authenticating a final grant are
  separate from invoking a business handler.
- Agent: an explicitly configured AS paired with existing PS; signed attempt
  owns its original credential and call context. Verify challenge, exchange
  and grant; expose an explicitly invoked signed continuation, never transport
  retries or implicit business execution.
- PS relay: validate Agent-facing request and exchange bindings before making
  a PS-signed request snapshot. Check AS result against the same immutable
  context before relaying `auth_token`. Host owns trusted HTTP transport and
  interaction orchestration.
- AS: verify request and return opaque evidence to Host policy. Issue only
  against a current verified context from this AS and a nonempty narrower or
  equal grant. Require atomic replay/consumption admission in the Host adapter
  on mutation paths. Persistent per-exchange state and operation idempotency
  remain Host responsibilities. Distinguish uncertain execution from rejection.

## Response and state gates

Use typed, non-logging results for 200 grant, 202 pending/approval/interaction/
clarification/claims, 402 payment required, and 403 denial. Require exact
expected response context and same-origin explicit continuation endpoint;
bound timeout, body, retries and credential validity. No generic redirects.
Only signed GET polls are automatic candidates; claims/clarification
continuation POST is a separate opt-in step, never the initial token or
business POST again. Reject `sub` in requested/disclosed claims, disclose
only names and values explicitly approved by Host; do not follow an
interaction URL with credentials. 402 returns a validated poll location and
bounded opaque information to Host; no payment is performed. Handle unknown
states without granting authority. AS denial differs from an unverifiable AS
response. [Claims §9.2](https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.2),
[deferred §11.8](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.8).

### State ownership

Agent-to-PS, PS-to-AS, and any Resource-held invocation are separate state
machines. A relayed Agent-facing 202 gets a PS-owned machine URL. Neither the
AS machine URL nor browser interaction URL becomes the Agent poll target.
The original PS role and identity sign AS polls and continuation POSTs;
the original Agent Token role and identity sign PS polls.

A Host-managed AS pending record is bound to a random unguessable handle and
immutable PS identity, Resource and AS, verified current Agent/presented
proofs and revocation handles, requested scope/identity/key context and a
bounded deadline. Poll/continuation admission authenticates the same PS and
checks appropriate current policy. Before terminal grant issuance the Host
must atomically claim the exchange under its own current trust/revocation and
authorization policy; the SDK rechecks bindings and upstream credential
lifetimes. This is separate from transport replay and from business effects.
No grant on expired, revoked, policy-unknown or unknown execution state.
Terminal AS poll state returns 410; support for retained Resource results
must not change that AS behavior. Unknown pending status remains pending
when a trusted Location is present; a generic locationless 202 is terminal
and never a grant. Only a verified grant becomes ready.

## Minimum evidence before a release

1. Build scoped wire and JWT fixtures independently (Go, Python or Rust),
   record the peer revision, and observe PS jwks_uri POST and AS-issued Auth
   JWT verification in each applicable direction. Separate token-exchange evidence from actual external
   deployment.
2. Local synthetic demo: four distinct roles, real hostname-verified HTTPS,
   signed GET and JSON POST, same-subject different issuer separation, no
   application invocation without authorization, explicit deferred continuation.
3. Cover verified scope/issuer/audience/PS/key consistency, bounded input and
   lifetime, signed body matching, fail-closed freshness and concurrent
   single admission; exercise malformed input only as bounded defensive unit
   checks. Never send rejection cases to hosted services.
4. Run existing and new tests on Ruby 3.4 and 4.0, independent review and
   remediation, exact Gem clean Docker installation, files and SHA-256; after
   owner MFA push verify version/bytes, exact source tag and release, and rerun
   from public Gem. Report any gate not actually run.

## Independent review

The reviewer found no P0 and three P1 design gaps: atomic issuance and
rechecking after deferred authorization, separation of PS-to-AS and
Agent-to-PS continuations, and strict handling of unsupported authority fields
and step-up issuer selection. Revised this document and independently
re-reviewed all three: no design P0/P1 remains. This review does not by itself authorize a
release. A later implementation review found a Resource Token freshness gap, corrected and re-reviewed without unresolved P0/P1 findings.

## Open review points

- Independently confirm the concrete continuation wire shapes before shipping.
- Independently review the credential and pending gates again on implemented code.
- Hosted/external interop outcome remains independent of local design approval.
