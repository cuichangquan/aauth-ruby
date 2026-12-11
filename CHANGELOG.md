# Changelog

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
