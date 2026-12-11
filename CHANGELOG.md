# Changelog

## 0.2.0 (unreleased)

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
