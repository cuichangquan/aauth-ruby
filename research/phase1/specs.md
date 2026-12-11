# Agent Identity Access for Ruby resources

Phase 1 requirements review · 2026-12-11 · Proposed v0.1.0 scope

A resource verifies the provider's signature on an agent token and the agent's signature on one HTTP request. On success, expose the verified issuer and agent identifier to application policy. This mode establishes no human identity, delegation or purchase consent.

## Baseline

- **A** — [AAuth Protocol 1.0 draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html), especially [§4.2.1](https://openid.net/specs/aauth-protocol-1_0-00.html#section-4.2.1) and [§11.3.4](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.3.4).
- **K** — [OpenID Signature Keys 1.0 draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html), especially [§3.9](https://openid.net/specs/openid-signature-keys-1_0-00.html#section-3.9) and [§7.3](https://openid.net/specs/openid-signature-keys-1_0-00.html#section-7.3).
- **H** — [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html), with [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html) for Structured Fields.

On 2026-12-11 the numbered sections of both drafts matched their respective [AAuth](https://openid.github.io/aauth-protocol/main.html) and [Signature Keys](https://openid.github.io/signature-keys/main.html) editor copies in text outside the references.

A specializes K for this request profile. The labels below summarize the drafts. They do not claim that a prototype implements these checks.

## Required verification path

| Step | Required by the profile | Reference |
| --- | --- | --- |
| 1. Select the signature | Parse structured fields. Require exactly one member of `Signature-Key`. Match its label in both `Signature-Input` and `Signature`. Unrelated signatures may coexist. | A §11.3.4, K §§3–3.2 |
| 2. Check coverage | Require `@method`, `@authority`, `@path`, `signature-key`, any locally required components and `@query` when the target has a query. Preserve the leading `?`, encoding, order and repetitions. If an absent query is explicitly covered, derive `?`. | A §11.3.3.1, H §§2.2–2.5 |
| 3. Check freshness | Require integer `created`. The default window is ±60 seconds. Reject older signatures as `invalid_signature` and newer ones beyond the window as `clock_skew`. Honor `expires` if supplied. Never require a nonce. | A §§11.3.3.2, 11.3.4.2 |
| 4. Read the token | Require the `jwt` scheme and its compact JWT string. Check header `typ=aa-agent+jwt`, `alg`, `kid` and payload `dwk=aauth-agent.json`, `iss`, `sub`, `jti`, `iat`, `exp`, `cnf.jwk`. Treat all fields as untrusted during discovery. | A §§5.3, 11.3.2, 11.5, K §3.9 |
| 5. Discover issuer keys | Apply the network restrictions in step 6 before each fetch. Validate the lowercase HTTPS issuer with host only, using ASCII domain labels. Resolve `{iss}/.well-known/aauth-agent.json`, require byte-identical metadata `issuer` and fetch its HTTPS `jwks_uri`. Ignore unknown metadata members. | A §§11.1–11.2, 11.4, K §§3.7, 3.9 |
| 6. Limit both fetches | Require HTTPS with TLS 1.2+, response size and timeout limits, and no cross-host redirects. Where resolution is available, exclude private, loopback and link-local destinations unless explicitly allowed and pin the checked address during the connection. | A §§11.4, 13.16, K §7.3 |
| 7. Select the provider key | Cache JWKS with expiry and size limits. Allow at most one JWKS fetch per issuer per minute, including retries. Select by `kid`. Unsupported unrelated keys must not invalidate the set. | A §11.4, K §7.2 |
| 8. Validate both key roles | Support Ed25519. Require fully specified algorithms in the JWT header and selected JWKs. Check key type and curve consistency. Reject missing, polymorphic (including `EdDSA`), symmetric, prohibited or unsupported algorithms and `none`. | A §§11.3.1, 11.5.1, K §§3.4, 7.1–7.5 |
| 9. Verify the token | Verify the JWS with the issuer key. Require `exp > now` without grace. Validate the case-sensitive `aauth:local@domain` identifier against the provider domain. Validate optional `ps` and `parent_agent` as a server ID and agent ID respectively. Use the parent claim for sub-agent status. | A §§5.2–5.3, 11.5.2 |
| 10. Verify the request | Verify the RFC 9421 signature using the verified token's `cnf.jwk`. Ignore the HTTP signature parameter `alg` for algorithm choice and validation. Any `keyid` for this label must agree with the selected key. Check the complete signed input in its declared order. | A §§5.3.3, 11.3.3–11.3.4, K §§4.3, 7.4, H §§2.5, 3.2 |

## Recommendations, options and proposed scope

| Topic | Draft status | Proposed v0.1.0 choice |
| --- | --- | --- |
| HTTP and trust | **Policy.** The protocol allows more methods and does not prescribe an issuer allowlist. | Accept bodyless GET only. Require preconfigured issuers before discovery and expose no identity on failure. |
| Algorithms | **SHOULD** support ES256 in addition to mandatory Ed25519 (A §11.3.1). | Start with Ed25519 for both roles to limit the first interoperability matrix. Document the ES256 gap. |
| Token time | Agent lifetime **SHOULD** stay within 24 hours. An `iat` age or future-skew check is **optional** (A §§5.3.1, 11.5.2). | Require `iat` without additional age checks. Use an injectable clock. |
| Rotation | **SHOULD** honor cache headers, evict by 24 hours, refresh on unknown `kid` or once after cached-key signature failure, and back off on fetch errors (A §11.4). | Enforce the one-minute floor across concurrent refreshes. Reuse an eligible cached key on fetch failure. Fail closed if none is usable. |
| Replay and revocation | Replay cache **MAY** be used. Known revocations require rejection (A §§11.3.4, 11.12.5). Assertion caching is **optional** (K §6.2). | No duplicate suppression within the window or immediate revocation feed. Do not emit `Signature-Key-Cache`. Reject the `cached` scheme. JWKS caching remains mandatory. |

## Response decisions and interpretation

| Event | HTTP behavior | Reference |
| --- | --- | --- |
| No credentials on initial request | Challenge with 401 and `AAuth-Requirement: requirement=agent-token`. | A §6.1 |
| Partial or invalid signature | Return 401 with a structured `Signature-Error`. For missing coverage, use `invalid_input` with `required_input`. Distinguish issuer, key, JWT, expiry, revocation, clock and signature failures. | A §§11.3.4, 11.9.1, K §5 |
| Unsupported scheme or algorithm | Use `unsupported_scheme` or `unsupported_algorithm`. Return the corresponding `Accept-Signature-Scheme` or `Accept-Signature-Alg` with the actual supported set unless the disclosure exception applies. | A §11.3.4, K §§4–5 |
| Verified identity denied by application | Return 403. Omit `Signature-Error` and both `Accept-Signature-*` fields. | A §11.3.4, K §5.3 |

Two details need explicit tests as the drafts evolve.

- A §6.1 illustrates an initial challenge with only the requirement header. A §11.9.1 describes a signature error on 401 generally. Follow §6.1 for an entirely unsigned request and §11.3.4 for an attempted signature with missing fields. Keep the cases separate.
- K §3.9 checks expiry before discovery. A §11.5.2 checks it after JWT signature verification. Reject obviously expired input early and recheck the verified token before releasing the identity. Keep signature freshness and token expiry independent.
