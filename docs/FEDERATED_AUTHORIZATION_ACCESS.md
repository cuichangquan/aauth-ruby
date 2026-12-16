# Federated Authorization Access (four-party)

Introduced in [v0.8.0](https://rubygems.org/gems/aauth/versions/0.8.0). An Agent signs a request to a Resource; the Resource
asks for an Auth Token; the Person Server (PS) verifies the request and
delegates the scoped decision to an Access Server (AS). The AS issues the Auth
Token, the PS checks it, and the Agent uses it to sign a new Resource request.
The Resource still decides whether to execute the operation.

```text
Agent → Resource (Person Token) → AS-targeted Resource Token challenge
Agent → PS (Agent Token) → AS (PS's signature + bound three-token body)
Agent ← PS ← AS Auth Token
Agent → Resource (Auth Token) → local account, scope and operation checks
```

Run the [four-role HTTPS example](../examples/federated_authorization/README.md)
first. For an adopted application, configure each exact canonical issuer
and expected HTTPS origin out of band. AS JWKS comes from
`/.well-known/aauth-access.json`; PS, AP and Resource keys come from their
own role metadata. Never add another trust origin from a JWT or Location.

- **Resource:** `AAuth::FederatedAuthorization::Resource` is framework-independent. Instantiate the Resource with its own signing key,
  published scope descriptions, trusted PS and `access_server:`. Pass the
  exact method, authority, target, singleton headers and raw body to
  `admit_request`. Return a typed `Decision.challenge`, `allow` or `deny`
  from a **side-effect-free** policy callback; invoke business logic only
  on `result.authorized?` with the verified body. The account key is
  `[result.evidence.issuer, result.evidence.subject]` (PS, directed subject).
- **Agent:** `AAuth::FederatedAuthorization::Agent` verifies the configured
  PS and AS and signs using the original Agent key. Use `prepare`, verify
  the real TLS response for that exact request, then `begin_authorization`.
  Poll the PS using the exchange's signed request; only an explicit
  continuation signs the original Resource request anew. Do not resend
  ambiguous business POSTs; keep business idempotency in the application.
- **PS:** `PersonServer#begin_exchange` authenticates the original signed
  Agent POST; its policy callback receives bounded verified context. The
  exchange gives the Host a PS-signed AS request and validates any resulting
  grant before returning it. Keep Agent-facing pending URLs on the PS.
- **AS:** `AccessServer#admit_request` verifies the signed PS POST and
  all token bindings; the Host evaluates authorization. `issue` can grant
  only a subset of the requested scopes, and needs a trusted atomic
  `claim_issuance` adapter. Use the stable claim ID across replicas, and
  combine the claim with live trust, revocation, policy and pending state.
  If a claim or outcome is uncertain, never issue again automatically.
  `hold` and `admit_continuation` bind subsequent PS requests; the Host
  supplies durable state, unguessable URLs, authorization transitions and
  terminal 410 behavior. The SDK exchange handles themselves are in-process
  and non-serializable.

## Response and security scope

Authenticated HTTPS GET and JSON POST, Ed25519, explicit published scopes,
exact PS/AS issuer selection, and direct Agent (no parent or upstream chain).
Signed 202 continuations distinguish approval, interaction, clarification,
and an explicitly allowed flat JSON string-claims profile (matches the
tested peer's shape; draft 00 does not define its general encoding). Reject
requests for subject or out-of-profile claims. Browser handoff is separate
from network polls. A 402 is an opaque, bounded application handoff, never
a payment; no SDK payment API, secret forwarding or automatic settlement.
Delegated token and business POSTs are never automatically resent.

No production user login, consent, identity scope/account grants, tenants,
missions, R3/Budgets, production Resource-held persistence, or
federated hosted compliance is claimed. Configure a trusted status adapter
returning a current authoritative observation for every relevant token kind.
Never restamp retrieved copies as fresh. The Host supplies durable replay
and issuance stores, identity mapping, app authorization and effect
idempotency. Do not log JWTs, private keys, bodies, interaction codes, full
pending URLs or personal claims. See the [design and review](FEDERATED_AUTHORIZATION_DESIGN.md).


## Deferred Resource delivery (v0.9.0)

Enable `resource_hold: true` on both Agent and Resource. Resource additionally
needs `pending_store:` and a dedicated GET polling route. Ordinary 401 flows and
the existing three-party API are unchanged. Return `Decision.hold` only for
operations the app can safely persist and authorize later. Poll through
`poll_pending` and re-evaluate the original verified operation and ownership on
every call. Do not use the pending URL as proof of authority.

The Agent receives 202, obtains an AS grant through the PS, then uses
`delivery.next_attempt` for a fresh signed GET. Use
`delivery.mark_poll_response_lost` when transport loses the response and
follow the retry interval. Never resend the original business POST to recover
a held result. A new requirement belongs to the poll GET; this version does not
auto-renew the original Resource Token.

The host store must atomically claim each invocation. The in-memory adapter
does not guarantee this across processes or restarts. Do not release a claim
when its result is unknown; reconcile it through the application's recovery
path. HTTP 409 `outcome_unknown` signals that reconciliation is needed.

For the codec and storage trust boundary, see the
[design](FEDERATED_DEFERRED_DELIVERY_DESIGN.md). For the HTTPS result-loss
scenario, see the [Docker example](../examples/federated_authorization/README.md).
