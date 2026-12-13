# AAuth Ruby SDK v0.5.0 (release-note draft)

AAuth Ruby can now sign and verify scoped HTTPS requests authorized by a
Resource-managed session. The Resource may authorize directly or involve an
authenticated user. The Agent explicitly handles the approval challenge and
polls using signed GETs. Subsequent signed GET and JSON POST requests can
present the opaque token; a session token is not a bearer credential.

- Existing Agent Identity GET/JSON POST APIs and runtime dependencies are unchanged.
- New APIs cover session-bound signing and verification, trusted-response parsing,
  deferred polling controls and interaction-code generation/normalization.
- The Rails order-read example illustrates application-owned approval, scope,
  expiry, revocation and token rotation. It is not a production consent server.
- The pinned Sidecat Go harness tests the common wire profile locally. This
  does not claim hosted Resource-Managed Access, complete draft 00, PS support,
  Person Identity, or production store failover.

The release candidate must pass installed-package validation and the exact
archive hash must be recorded before publication. No publishing or tagging
is performed by CI.
