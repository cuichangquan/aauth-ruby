# Person Identity Access: trust foundation

First implementation slice of [the v0.6.0 design](V0_6_0_PERSON_IDENTITY_ACCESS.md).
The new modules are internal and are not loaded into existing public API paths.

- The PS resolver validates only explicitly configured issuer identifiers and
  fetches metadata via the existing pinned, bounded TLS transport. It validates
  the PS role and both required token endpoint URLs without calling them.
  Same-origin-only key discovery is the default in this slice; no redirects.
  It enforces bounded metadata/key data, non-stale caching, no-store semantics,
  and a per-issuer fetch budget. The budget can be shared by compatible
  application adapters; default coordination is inside a resolver only.
  Deployment-wide coordination with legacy Agent Provider lookups is not
  implemented, so this is not a deployment-wide rate guarantee.
- The token verifier authenticates the PS's Ed25519 JWT, exact configured
  audience, one-hour lifetime bound and the confirmation public key. It
  returns **only an internal credential proof**. It does not check an incoming
  HTTP message, grant permission or establish that any caller possesses the key.
- A future Resource adapter must check HTTP proof, host policy, and POST replay
  before exposing identity or body, and recheck credential expiry and revocation
  after I/O. The provided revocation callback is a local host policy interface
  (not an issuer introspection request); anything other than a known active
  state fails closed. No production revocation feed is implemented here.
- Unsigned or unauthorized identities cannot be inferred from a token subject.
  This slice does not add the public Resource verifier, Agent acquisition or
  signing APIs, Rails demo, hosted integration, or a new release.

Tests use the independently generated synthetic draft-00 fixture from design
PR #31. They verify the PS JWT and confirm that the extracted key verifies the
independent proofs; this does not yet exercise the SDK parsing or admitting
the signed HTTP request. Regression tests cover the existing APIs, which are
unchanged. The next slice connects the internal foundation to an opt-in
Resource HTTP verification path.
