# Changelog

## 0.10.0 (unreleased)

- Extend the four-party HTTPS example to held GET and JSON POST, with no
  dispatch before approval and no repeat business POST after result loss.
- Add defensive regression coverage for held-grant identity/key/scope
  binding and revocation around claim, execution and result disclosure.
- Align published onboarding commands with v0.9.0.

## 0.9.0 (2026-12-16)

- Add opt-in Resource-held delivery to Federated Authorization. Keep the
  original signed GET or JSON POST; use a signed GET to obtain the stored
  result without resending the business POST.
- Bind stored invocations to the original HTTPS authority, Resource, PS,
  AS, person, Agent key and scope. Require a trusted atomic store and
  recheck current host policy before execution or result disclosure.
- Record the separate hosted Sidecat Go immediate-issuance read on the
  published 0.8.0 Gem; it did not exercise hosted deferred behavior.

## 0.8.0 (2026-12-15)

- Add opt-in draft-00 four-party Resource and Agent access, Person Server relay,
  and Access Server proof and issuance primitives for Ed25519 HTTPS.
- Bind requested scope, exact Resource, directed person, Agent key and upstream
  lifetimes across the exchange. Keep the application decision and durable
  consent/revocation/issuance state with the Host.
- Add explicit deferred and payment-required handoff handling without automatic
  business POST resend or payment, plus a synthetic Docker HTTPS demo and
  independent Sidecat Go crossover.
- Record the separate hosted v0.7.0 immediate read check. No hosted federation,
  payment execution or production consent store is claimed.

## 0.7.0 (2026-12-14)

- Add opt-in three-party PS Authorization for Ed25519 HTTPS GET and JSON POST.
- Bind Resource challenges to verified Person or Auth credentials, verify the PS grant,
  and keep consent and application authorization separate.
- Separate explicit 401 continuation, PS approval polling and Resource-held invocation
  retrieval. Do not automatically resend business POSTs.
- Add a controlled synthetic Rails HTTPS demo and independent Go wire fixtures.
- Preserve older public APIs and runtime dependencies. No federation, production PS
  or hosted three-party PS interoperability is claimed.

## 0.6.0 (2026-12-13)

- Add opt-in Person Identity Access for Ed25519 signed HTTPS GET and JSON POST.
- Add explicit Agent acquisition, deferred polling and Resource-bound request
  signing. Keep authenticated directed identity separate from app authorization.
- Add synthetic Rails HTTPS member-benefits and independent Sidecat Go wire
  verification for the installed Gem. Preserve existing APIs and dependencies.
- Does not include PS Authorization, federation, or a production Person Server.

## 0.5.0 (2026-12-13)

- Add opt-in Resource-Managed Access. Bind Resource-issued sessions to signed
  HTTPS GET and JSON POST requests while preserving the Agent Identity APIs.
- Add structured requirements, bounded deferred response parsing, poll timing,
  and single-use interaction-code helpers. Host applications own login,
  consent, grant persistence, rotation and revocation.
- Add an installed-Gem Rails approval demo with loopback HTTPS and a separate
  bidirectional interoperability harness pinned to the Sidecat Go SDK.
- No new SDK runtime dependencies. Person Server and hosted Resource-Managed
  interoperation are not included.

## 0.4.0 (2026-12-12)

- Add a local signed A2A Task example using the published a2a-rails Gem.
- Show Rails POST verification with a shared PostgreSQL replay store.
- Ship the runnable Rails examples in the Gem, including a signed HTTPS GET
  to a Rails controller. See the [Rails guide](examples/rails/README.md).
- Keep the SDK independent of Rails and A2A. Existing GET and POST response
  fields, Ruby diagnostics and runtime dependencies are unchanged.

## 0.3.1 (2026-12-12)

- Fix the packaged POST guide and example comments so they match released APIs.
- Preserve existing verifier error values and HTTP response fields while
  testing issuer rejection and signing a JSON POST with no query.
- Automate bidirectional interoperability against a freshly installed Gem
  on Ruby 3.4 and 4.0; no new runtime dependency or API behavior change.

## 0.3.0 (2026-12-12)

- Add AAuth::Signer for Ed25519 GET and JSON POST with an externally issued
  Agent Token, bounded inputs and immutable exact-wire snapshots.
- Keep receiver behavior and both verification APIs unchanged.
- Add the sender guide, controlled HTTPS Docker demo, and bidirectional
  Python and Go interoperability harness. No new runtime dependencies.

## 0.2.0 (2026-12-11)

- Add opt-in JSON POST verification with signed Content-Digest and Content-Type,
  a shared atomic replay claim, and an immutable verified-body result.
- Preserve the GET verification API and require fail-closed stores and trusted
  ingress for POST. The packaged Docker demo includes independent Python and
  Go signed wire fixtures.
- Add the POST integration guide and reproducible isolated HTTPS and
  PostgreSQL checks. No new runtime dependency or signing algorithm.

## 0.1.1 (2026-12-11)

- Tighten registered JWT claim validation for the supported Agent Token profile.
- Return the negotiated scheme error for unsupported Signature-Key schemes.
- Clarify public RubyGems versus candidate Docker verification.

## 0.1.0

- Add verification for bodyless GET requests in the Agent Identity Access profile
  of OpenID AAuth Protocol 1.0 draft 00.
- Verify Ed25519 Agent Tokens and request signatures using configured trusted
  issuers. Return verified agent identity separately from application policy.
- Add a Docker tea-price lookup demo with five expected outcomes and retain the
  Phase 1 Python-generated fixtures for interoperability regression coverage.
