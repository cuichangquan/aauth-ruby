# Using Resource-Managed Access

This is the optional v0.5.0 profile for [AAuth draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html#section-4.2.2), not a replacement for the existing Agent Identity APIs. It supports Ed25519 Agent Tokens, scoped HTTPS GET and JSON POST, and host-managed approval. The SDK does not send HTTP, enroll Agents with providers, store grants, or log users in.

## Agent

Use the existing `AAuth::Signer` with the Agent Provider's token and its matching key, and set its authority to the configured Resource. Sign a fresh bodyless request to start authorization:

```ruby
request = signer.sign_resource_request(method: "GET", target: "/authorize",
                                       interaction: true)
```

Send exactly that snapshot over certificate- and hostname-verified HTTPS, with redirects and automatic signing retries disabled. Call `AAuth::ResourceManaged::Response.parse(origin:, request_target:, status:, headers:, body:)` with the verified origin and the actual request target; preserve singleton field occurrence information. Do not pass forged metadata or a response from a proxy/redirect as if it came from the configured Resource. If the returned response is pending, show its user interaction instructions only when appropriate. Poll the returned target using a fresh signed GET (without the original POST body); honor the returned wait and a bounded deadline. Only use a separate interaction origin if you explicitly trust it via `interaction_origins:`. Pass `prior_interval:` on subsequent polls for backoff. The SDK does not launch a browser or send the polling request. An interaction URL is for the user only; don't send any Agent credentials there.

Persist an opaque session only for the configured HTTPS origin, signing key, account and grant. Serialize exchanges within that session, or use a compare-and-swap so older responses cannot overwrite a newer token. On an authenticated response that carries a replacement, use it on the next request. Keep tokens out of logs. An application request with an active session is explicit:

```ruby
request = signer.sign_resource_request(method: "GET", target: "/orders/42",
                                       session_token: token)
```

Use `body:` with `method: "POST"` only for an already-authorized JSON operation. Never automatically resubmit a business POST after timeout or approval. Use host idempotency and a status query where needed.

## Resource

Call `Verifier#verify_resource_request` with canonical configured `origin:` (not derived from a request-supplied or untrusted forwarded header), exact trusted-ingress authority/target/headers and pre-bounded raw body. Duplicate retained headers must be rejected at ingress. When no session is expected, pass `purpose: :identity` **only** on separately routed enrollment/poll endpoints; successful verification authenticates an Agent and does not authorize any protected operation. User approval must happen in an authenticated, CSRF-protected UI; the single-use interaction code links sessions and cannot grant permission by itself.

Protected operations use the default `purpose: :session`. Provide a trusted, read-only `session_lookup:` callable accepting `principal:`, `token_digest:`, `method:`, and `target:`. The principal includes verified issuer, Agent ID, RFC 7638 key thumbprint and configured origin. The supplied token digest is lowercase SHA-256 hex; no raw token is passed to the lookup. Look up the digest and check all principal fields, grant ownership, current validity and operation scope. Return `AAuth::ResourceManaged::SessionGrant.new(expires_at: epoch_seconds)` on success, or nil to deny. A fault does not authorize access. The narrow SDK profile bounds token68 credentials to 4 KiB and requires the optional AAuth-Capabilities header to be covered if present. For a Resource mapping, a missing Agent credential yields an Agent Token challenge; invalid signatures use Signature-Error. A missing, malformed or unauthorized session is not a signature error. Treat it as 403 or explicitly start a new authorization flow at a separately routed endpoint. An unavailable session, key, or replay backend is operational failure (503), not a grant. Plain GET results do not expose a body; POST results return only the exact verified bytes after the admission gate. An application must re-evaluate relevant policy within its mutation transaction and enforce business idempotency; SDK replay claims are not business commits.

The Resource controls storage, policy, pending expiry, revocation and rotation. Use one atomic transition to deliver the first authenticated terminal result; after delivery, return 410 to subsequent authorized polls. A lost terminal response does not justify returning the same token again. Require fresh authorization explicitly where necessary.

See the [design and draft scope](V0_5_0_RESOURCE_MANAGED_ACCESS.md).
