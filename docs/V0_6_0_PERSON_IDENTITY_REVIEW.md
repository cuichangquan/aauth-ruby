# v0.6.0 Person Identity design: implementation handoff

No production SDK source or public release changes are included.

## Gaps from the published v0.5.0 source

| Existing implementation | Planned change, not in this PR |
| --- | --- |
| `lib/aauth/verifier.rb` verifies Agent JWTs only; `Result` exposes Agent issuer/ID, and legacy GET errors are already part of its contract. | Extract only shared envelope/claims primitives internally and introduce an explicit Person verification path, separate result and typed challenge. Do not route Person JWTs through the old Agent APIs. |
| `lib/aauth/issuer_keys.rb` currently uses the Agent role path, caches selected keys and has bounded pinned HTTPS transport. | Add a role-specific PS metadata contract and issuer-level fetch budget without cross-role cache trust. Separate Resource JWKS lookup from Agent-side token endpoint admission. |
| `lib/aauth/signer.rb` accepts a matching Agent credential and snapshots signed GET/JSON POST; its shape/key checks do not validate the Agent JWT's AP signature. | Add a private common signing component and explicit validated Person credentials and authorization exchange. Verify the Agent's signed PS designation before acquisition. |
| `post_admission.rb`, `post_body_integrity.rb` and `post_replay_gate.rb` bind raw body, query presence and shared replay state. | Extend the authenticated Person route with the existing raw-byte invariants and replay mechanism. Credential type changes do not introduce a second replay namespace. Application authorization and mutation accounting still happen in the host. |
| `resource_managed/response.rb` handles RMA responses and session replacement, not Person requirements or PS acquisition. | Reuse private parsing/pacing ideas, not the RMA session credential or its public contract. Preserve all existing RMA behavior. |
| Existing Rails and Sidecat coverage is Agent Identity and Resource-Managed Access. | Treat it as regression material; add new Person-specific Rails and peer checks only in the authorized implementation phase. |

## Independent validation

- [Fixture and instructions](../research/person_identity_wire/README.md): deterministic Go standard-library generation and self-check, plus independent Ruby/OpenSSL verification of both JWTs, all three independently reconstructed HTTP signature bases and exact signed POST body digests. Public v0.5.0's existing Agent POST was exercised on Ruby 3.4.13 and 4.0.10 with offline discovery, not the future Person verifier.
- [Peer smoke](../research/person_identity_sidecat/README.md): Sidecat Go's independent client, PS and Resource accepted the identity-only synthetic flow for GET and JSON POST. No network traffic was emitted by the executable. Different pre-WG specification pin; this is corroboration of overlap, not Ruby/Go interoperation or a hosted-service check.
- SHA-256 of the independently generated JSON:
  `62eb30b452835a6b3f9ce6146b2da34643c9c507d219e55d3a86152bf26efa5c`.

## Independent design review and corrections

The independent reviewer was not the author of the design or fixture. Findings and corrections:

1. Defined precedence for a Person Token challenge versus malformed/invalid proof, and kept authentication, operational failures and authenticated host denial distinct.
2. Put interaction capability in the Person request's JSON body. Bound response consumption to the actual receipt and issuing PS, not an origin match alone; invalidate exchanges/cache on Agent, local account, or signing-key rebind.
3. Capped all per-issuer JWKS fetches, not just refresh. Kept Role/PS trust separated and made no-store and stale/unknown results fail closed without unbounded retries.
4. Clarified exact HTTP `keyid` consistency, signature freshness, polling guidance and reuse of existing replay admission without giving identity/assertion the effect of authority.

The [design](V0_6_0_PERSON_IDENTITY_ACCESS.md) is ready for the owner to approve the implementation phase. The remaining gates are proving the specified Ruby APIs, hosted and real-TLS checks in authorized environments, a conformance delta review if upstream changes, and operational revocation delivery/freshness for production. None is reported as completed.

Re-review: PASS on design SHA-256
`93577a11309711396ea83848ce5aa93d1a0d1137371843bca6e7c8bf8339bd55`.
No remaining design blocker for the stated narrow profile. The approved
implementation must satisfy the gates above; publication is a separate decision.
