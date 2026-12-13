# Person Identity Access (draft 00)

Person Identity identifies the person that a PS says an Agent acts for **at one
Resource**. It does not authenticate an app account, prove legal identity or user
consent, carry a permission, or replace an Auth Token. Map the verified
issuer/subject to your own local principal and then make an authorization
decision. Keep this profile separate from Agent Identity and Resource-Managed
sessions. Existing public APIs continue to work unchanged.

## Resource: verify first, then apply application policy

```ruby
require "aauth"

key_fetch_budget = AAuth::PersonIdentity::KeyFetchBudget.new
resource = AAuth::PersonIdentity::Resource.new(
  resource_id: "https://shop.example",
  request_origin: "https://shop.example",
  trusted_person_servers: ["https://ps.example"],
  fetch_budget: key_fetch_budget,
  revocation: ->(issuer, token_id) { revocation_index.status(issuer, token_id) },
  post: shared_post_profile # omit for read-only GET
)

proof = resource.verify_request(
  method: request_method, authority: trusted_wire_authority,
  target: raw_request_target, headers: singleton_headers, body: exact_body
)
if proof.success?
  member = members.find_by(
    person_server: proof.identity.issuer, directed_subject: proof.identity.subject
  )
  # Use host policy to grant or deny. For JSON POST use proof.verified_body,
  # not an independently parsed or reconstructed body.
end
```

Use the target and body exactly as received from trusted ingress. Enforce
limits and reject repeated credential fields at ingress before building a
Ruby Hash; never derive the configured audience from a forwarded Host.
Without a Person credential, send the verifier's 401 challenge headers.
Use bounded verifier codes and documented status mappings, distinguish
unavailable backends (503) from proof failures (401), and return an
authenticated policy refusal as 403 without signature negotiation headers.

The revocation adapter must derive a current, authenticated local answer and
return `:active` or `:revoked` explicitly. A stale or unavailable status must
not be treated as active. The SDK provides the callback, not an issuer status
service or a production revocation feed. A shared POST replay ledger is not a
business idempotency store. Make account and operation decisions in your host
application, with transactionally enforced policy where needed. Share one
`KeyFetchBudget` with `AAuth::Verifier` and Person Identity components that
operate together, including when one host is both AP and PS. Role-specific
keys and caches remain separate; the budget shares only the per-issuer
request limit. It is in-process, not a fleet-wide distribution guarantee.

## Agent: obtain and use a Resource-bound credential

```ruby
agent = AAuth::PersonIdentity::Agent.new(
  person_server: "https://ps.example",
  private_key: agent_key, agent_token: issued_agent_token,
  trusted_agent_providers: ["https://ap.example"],
  fetch_budget: key_fetch_budget, # share if this process holds both roles
  resources: { "https://shop.example" => "https://shop.example" }
)
exchange = agent.begin_acquisition(resource_id: "https://shop.example", interaction: true)
snapshot = exchange.request
reply = transport.send_exact(snapshot) # your TLS-verified, no-redirect client
step = exchange.receive(response: AAuth::PersonIdentity::Agent::Response.new(
  request: snapshot, origin: reply.origin, status: reply.status, headers: reply.headers, body: reply.body
))
# If step.pending?, present step.interaction_url/code where applicable.
# Schedule exchange.poll_request after step.retry_after, then pass its paired response to receive.
# If complete, use the authenticated opaque credential, not the raw PS payload.
if step.credential
  signed = agent.sign_request(credential: step.credential, method: "GET",
                              target: "/members/benefits")
  transport.send_exact(signed)
end
```

The SDK prepares signed snapshots; the host transport owns HTTPS certificate
and hostname verification, request/response pairing, bounded reads, deadlines,
notifications and scheduling. Do not follow redirects, log tokens, or
automatically repeat a business POST. A poll is a newly signed same-origin GET
to the PS, not a repost to the Resource. Send an Agent Token only to the
configured trusted PS endpoint. The Person credential is opaque and tied to
the verified Agent key and its configured Resource; never forward it to
another origin or use it to authenticate a different local account.
`agent.cached_credential(resource_id:)` returns only a current credential
outside the five-minute refresh margin; otherwise start a new explicit
acquisition. Do not retry a timed-out business request based on successful login.
An Agent instance is scoped to its one verified local binding. Recreate it when
switching local accounts, identities or keys.

## Verified profile and limits

Ed25519, signed HTTPS GET and JSON POST, single exact Resource audience,
and trusted PS Discovery are the intended release profile. See the
[design and requirements](V0_6_0_PERSON_IDENTITY_ACCESS.md), [review](V0_6_0_PERSON_IDENTITY_REVIEW.md)
and [foundation details](V0_6_0_PERSON_IDENTITY_FOUNDATION.md).
The [Rails member demo](../examples/person_identity_rails/README.md) uses
synthetic data and keeps account policy outside the SDK. We do not implement
PS Authorization, federation, missions, delegation, identity proofing,
production PS hosting, or payment approval.

[Sidecat Go crossover](https://github.com/cuichangquan/aauth-ruby/tree/main/research/person_identity_crossover) uses a
local pinned independent implementation in both directions, with exact JSON
bytes and directed issuer/subject checks. The Rails demo separately uses real
loopback HTTPS with certificate and hostname verification. Neither is a
hosted Person Server test. The demo uses separate logical actors and is not a
shared-budget or fleet-throttling demonstration. The public Sidecat sandbox documented for an Agent
Provider is not evidence of a permitted external Person Server test.
