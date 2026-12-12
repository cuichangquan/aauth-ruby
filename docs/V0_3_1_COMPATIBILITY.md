# v0.3.1: issuer rejection compatibility

Both verifier entry points reject an Agent Token from an issuer outside the
application allowlist before metadata discovery. Both return the Ruby diagnostic
`:invalid_issuer`; no issuer, verified agent identity or verified POST body is
returned. POST does not reserve a replay slot on this failure.

| Condition | Ruby diagnostic | GET Signature-Error | POST Signature-Error |
| --- | --- | --- | --- |
| JWT issuer outside the allowlist | `:invalid_issuer` | `error=invalid_issuer` (legacy) | `error=invalid_jwt` |
| Trusted-origin discovery metadata lacks an issuer | `:issuer_missing` | `error=issuer_missing` | `error=issuer_missing` |
| Trusted-origin discovery metadata has a different issuer | `:issuer_mismatch` | `error=issuer_mismatch` | `error=issuer_mismatch` |

[Protocol draft 00 §11.3.4](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.3.4)
maps JWT verification failure to `invalid_jwt`.
[Signature Keys draft 00 §10.2.1](https://openid.net/specs/openid-signature-keys-1_0-00.html#section-10.2.1)
registers the Signature-Error header; its error definitions in
[§5.4.9–11](https://openid.net/specs/openid-signature-keys-1_0-00.html#section-5.4.9)
distinguish malformed/invalid tokens from discovery issuer failures. The
published list does not define `invalid_issuer`. The POST code is an SDK
policy mapping for this local trust failure, not a new protocol code.
Upstream working drafts retain the applicable error meanings; the open
[Protocol PR #23](https://github.com/openid/aauth-protocol/pull/23) is an algorithm
proposal and does not change this decision.

Do not change the GET wire value in a patch: callers already receive it
from `Result#response_headers`, and exact-matching clients or operational
metrics can depend on it. [v0.2.0 evidence](V0_2_0_RELEASE_EVIDENCE.md) documents
why it was retained. There is no access-control change. The v0.4.0 examples keep
these values as well. A future normalization requires a separate migration
decision and maintainer approval. During a transition,
consumers should accept either wire value, while local diagnostics
and issuer metadata errors keep their existing meanings. Authorization must deny
on either value; telemetry can use the local error symbol where available.
