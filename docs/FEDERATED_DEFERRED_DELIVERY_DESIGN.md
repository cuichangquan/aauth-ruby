# Federated deferred Resource delivery (v0.9 candidate)

Baseline: released v0.8.0, build `0485bd7`; initial main `4a706ce`. This
document specifies an opt-in Ed25519 / HTTPS / GET and JSON POST profile, not
full AAuth conformance. Existing three-party storage and four-party 401 flows
are unchanged. This proposal does not introduce consent infrastructure,
payments, persistent adapters, new algorithms, missions, budgets or R3.

## Wire requirements

| Source | Applicable behavior | Acceptance evidence |
| --- | --- | --- |
| [Protocol draft 00 §6.5.1](https://openid.net/specs/aauth-protocol-1_0-00.html#section-6.5.1) | The Agent handles both 401 and 202 when this profile is enabled. Resource hold is optional per request. Keep the original authenticated request and send only a freshly signed GET to poll. A successful application 202 without Location is terminal. | Opt-in/out and GET/UTF-8 JSON POST; original method, target and exact verified bytes; business POST count of one. |
| [§6.7, §9.4](https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.4) | Separate configured PS and AS, AS-issued Auth Token, Resource audience and Agent key. Identity is (PS, subject), not (AS, subject). Scope limits are not application permission. | Wrong subject/PS/AS, key, scope and ownership do not run work or disclose results. |
| [§11.8](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.8) | Initial hold 202 supplies AAuth-Requirement (auth-token and Resource Token), same-origin Location, Retry-After, no-store and JSON string status. Unknown status remains pending. Default to 5s if Retry-After is absent, use at least max(previous + 5s, server delay) on 429, and end on 410. Never poll early to fit a local wait budget. | Controlled clocks, separate destinations and credentials, missing Location and expiry. |
| [Signature Keys draft 01 Appendix D](https://openid.net/specs/openid-signature-keys-1_0.html#appendix-D) | Retain the current draft-00 baseline. The published revision moves the `dwk` registration and updates the protocol reference and workgroup name; no change to the signing or Deferred Delivery subset here. | Existing independent fixture and signed request regression. |

## Proposed API

Add opt-in `resource_hold: true` to federated Agent construction and
`.from_person_identity` (off by default; no change to PS Authorization
constructors). Reuse its existing request planner and delivery lifecycle.
Resource already exposes `pending_store:` and `pending_path_prefix:`; accept
them for federation only with `resource_hold: true`, a trusted store and dedicated route, and use
`Decision.hold(required_scopes:)` and `poll_pending`. The app passes its
policy and execution callback. The default configuration still rejects hold.
The SDK never sends or restarts a business request itself. Agent→PS uses the
Agent Token; PS→AS is a separate PS-signed exchange; Agent→Resource polling
uses the AS-issued Auth Token. Never follow signed redirects or move the poll
handle. The local monotonic waiting budget remains finite. A new unsupported
requirement returns the exact signed poll attempt to the host, never the
original business request. Renewing the original Resource Token is not a
goal for this release.

An optional SDK reference in-memory adapter demonstrates the store contract,
not production safety. Use a distinct federated record type or explicit
versioned storage profile: do not decode three-party records as federated
records. Persist canonical HTTPS request authority, configured Resource and AS, the PS and directed subject, Agent
key thumbprint, original verified method/target/bytes, scopes and expiry.
Reuse generic storage operations and bounded result snapshots where their
contracts really coincide; do not share the three-party issuer predicate.

## Execution and result disclosure

1. Save the pre-authorization invocation before returning a Location. Until a
   valid poll, the application callback has not run. Storage failure does not
   dispatch or return a usable Location.
2. Validate a fresh signed GET using the configured Resource origin and AS
   resolver. Check the token's audience, person pair, Agent key, current
   expiry/revocation, required scope and current host policy on the original
   operation. The grant has no standard invocation-id claim: do not promise
   cryptographic binding to one invocation prior to its first claim.
3. Atomically claim by invocation, with completion owner (verified AS issuer,
   jti). Two different otherwise-valid grants cannot claim the same
   invocation. After claim, recheck current eligibility before execution.
   Dispatch only the preserved original target and verified bytes.
4. Commit an immutable, bounded result. On crash, storage failure, or an
   uncertain callback outcome, leave the committed claim consumed. The SDK
   does not retry or promise exactly-once completion across external side
   effects. Keep an outcome-unknown tombstone where the store allows it; do not
   steal an unresolved claim after timeout or restart. Only a confirmed stored
   receipt can be replayed; an ambiguous save stays pending or unknown. Host
   adapters require durable CAS and host-specific recovery,
   idempotency, and transaction boundaries. Prevent record/handle reuse.
5. A later fresh authenticated GET under the completion grant may replay the
   saved result, until that grant expires even if the pre-claim deadline has
   passed. Recheck current policy, ownership and credential state before
   disclosing it, including after the callback returns. Revocation detected
   after dispatch suppresses disclosure but cannot undo the operation. Current
   revocation checks are not atomic with external effects. Don't disclose across
   grant IDs or issuers. Use private bounded storage with access controls and
   expiry cleanup for request/result bytes. Send no-store; don't log raw tokens,
   protected payloads or complete poll URLs.

## Verification plan

- Run GET and UTF-8 JSON POST from initial 202 through approval and completion;
  count initial business POST, actual dispatch and saved response. Repeat after
  simulated response loss; assert one POST, one dispatch and the same result.
- Try overlapping calls with the same grant and with competing valid grants;
  assert at most one claim and no result disclosure to the losing grant. Check
  wrong person/PS/AS/audience/key/scope, host denials and stale status with
  callback count zero; use only controlled defensive regression cases.
- Cover data preservation, old record rejection, failed create, uncertain
  completion, pre-dispatch storage failure, missing status observations,
  post-claim and post-completion revocation, ownership drift, application 202, 429, 410,
  and retrieval after hold expiry but before the original grant expiry.
- Maintain old 401 flows and all five access modes; run both Ruby series,
  packaged HTTPS demo and independent Go suite. Prove new wire behavior
  separately with an independent implementation or fixture. Do not infer
  deployment or multi-process guarantees from an in-memory test.
- Hosted v0.8 interoperability is a separate result with explicit evidence
  for immediate grant, consent pending, and Resource hold. An unavailable
  sandbox does not prevent controlled development. Published v0.8 has no SDK
  Resource-held flow; an interoperability incompatibility does
  not justify bypassing signature, scope, TLS or trust validation.

## Host and SDK API sketch

The application controls TLS, dispatch, policy, and durable state; SDK controls
signature verification, credential and origin binding, and the claim protocol.
The caller uses explicit APIs (see the [executable example](../examples/federated_authorization/check.rb)
for complete configuration, verified transport and response handling):

```ruby
resource = AAuth::FederatedAuthorization::Resource.new(
  **resource_config, resource_hold: true, pending_store: host_store,
  pending_path_prefix: "/delivery/"
)
planner = AAuth::FederatedAuthorization::Agent.from_person_identity(
  agent: identity_agent, resource_id: resource_id, access_server: access_server,
  resource_hold: true
)
# The direct Agent constructor also accepts resource_hold: true.
attempt = planner.prepare(credential: person, method: "POST", target: "/preview", body: json)
initial = send_once_and_bind(attempt.request, origin: resource_origin)
exchange = planner.begin_authorization(attempt:, response: initial, allowed_scopes: ["orders:preview"])

# Send exchange.request to PS. While PS reports pending, wait and send
# exchange.poll_request; bind each verified HTTP response to that exact request.
# On an authorized step:
delivery = step.delivery
if delivery.mode == :held_resource
  poll = delivery.next_attempt
  # Send poll.request (GET), never the original POST. If the response is lost,
  # call delivery.mark_poll_response_lost and wait before making a fresh GET.
else
  # 401 path only: decide separately whether to use the single explicit retry.
end

# On the Resource's dedicated GET route:
result = resource.poll_pending(
  authority: trusted_authority, target: raw_target, headers: request_headers,
  policy: check_current_original_operation, invoke: make_read_only_preview
)
```

## Independent review record

Design review confirmed the distinct PS/AS bindings and per-invocation atomic
claim. It required clearer pacing, failure and privacy semantics; the updated
requirements above avoid shortening server delays, preserve an uncertain claim
and separate private storage from HTTP caching. Implementation review identified
that a shared store must bind the actual HTTPS authority, even when the
canonical Resource ID is unchanged. The federated record includes that authority
and the defensive regression verifies a second configured authority cannot
dispatch or disclose the result. Existing three-party storage format is not
changed.
