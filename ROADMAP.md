# Development Roadmap

Last updated: 2026-12-23

## Goal

Become the first-choice independent Ruby SDK for Agent Auth (AAuth) as the protocol matures. Prioritize security, specification fidelity, interoperability, ease of adoption, and maintainability. Keep the core independent of Rails and other agent SDKs.

This is a living plan, not a release commitment or a claim of protocol conformance. Version assignments are provisional.

## Current baseline

[v0.9.0](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.9.0) is
[published on RubyGems](https://rubygems.org/gems/aauth/versions/0.9.0).
The published Gem matches the reviewed build at `7f06d14` (SHA-256
`1a38f889370aca9139a7e33e16603825435d3d7167839f3d0fef4f3283a59517`).
See [archive CI](https://github.com/cuichangquan/aauth-ruby/actions/runs/49684781734)
and [held-result CI](https://github.com/cuichangquan/aauth-ruby/actions/runs/49684786301).
The separate [hosted Person Server check](research/hosted_ps_070/README.md)
used v0.7.0 and Sidecat's synthetic three-party read, on both Rubies. The
[external v0.4.0 result](research/external_040/README.md) covers Agent Identity GET only.

## Next action

Finish v0.10.0 quality and interoperability verification, including held GET and POST,
claim and disclosure boundaries, and packaged reproduction. [Candidate evidence](docs/V0_10_0_QUALITY_EVIDENCE.md). The [hosted v0.8.0 check](research/hosted_federation_080/README.md)
verified immediate issuance and a synthetic GET on both Ruby versions; it did
not verify hosted consent pending or Resource-held execution.
[Deferred delivery design](docs/FEDERATED_DEFERRED_DELIVERY_DESIGN.md) ·
[Existing access guide](docs/FEDERATED_AUTHORIZATION_ACCESS.md) ·
[Go crossover](research/federated_interop/README.md).

## Completed P0 gate

- Independently reviewed v0.1.0, verified the published archive on both Ruby
  series, and addressed findings in [PR #4](https://github.com/cuichangquan/aauth-ruby/pull/4).
- Published [v0.1.1 on RubyGems](https://rubygems.org/gems/aauth/versions/0.1.1)
  and [GitHub](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.1.1).
  The public Gem matched the approved SHA-256 and passed all five packaged
  demo cases on Ruby 3.4.13 and 4.0.10.
- [Review and verification record](docs/P0_REVIEW_2026-12-11.md) ·
  [Release commit CI](https://github.com/cuichangquan/aauth-ruby/actions/runs/48743557467).

## Release sequence

| Target | Priority | Scope | Status |
| --- | --- | --- | --- |
| v0.1.0 | — | Initial Agent Identity Access verification | Released |
| v0.1.1 | P0 | Supported-profile validation and distribution hardening | Released and verified |
| v0.2.0 | P1 | Opt-in POST, signed JSON content integrity and host-supplied atomic replay claim (Ed25519) | Released and verified |
| v0.3.0 | P1 | Agent-side GET and JSON POST request signing | Released and verified |
| v0.3.1 | Patch | Packaged guidance, response contracts and installed-Gem interoperability checks | Released and verified |
| v0.4.0 | P2 | Packaged Rails GET, shared-store POST and local A2A examples | Released and verified |
| v0.5.0 | P3 | Resource-Managed Access | Released and verified |
| v0.6.0 | P3 | Person Identity Access | Released and verified |
| v0.7.0 | P3 | PS Authorization | Released and verified in controlled tests |
| v0.8.0 | P3 | Bounded four-party Federated Authorization | Released; controlled Docker and Go verified |
| v0.9.0 | P3 | Opt-in Resource-held federated invocation and signed GET result retrieval | Released and verified in controlled tests |
| v0.10.0 | P3 | Held-flow quality and interoperability evidence | Unreleased |
| Later | P3 | Hosted four-party evidence and separate extensions | Planned |
| v1.0.0 | — | Stable API after specification maturity and demonstrated interoperability | Future |

## Priority backlog

| Priority | Work | Outcome |
| --- | --- | --- |
| P0 | Independent security review | Findings resolved or explicitly documented before release |
| P0 | Specification gap review | Traceable requirements and supported-profile limitations |
| P0 | Published Gem verification | Reproducible clean-install results |
| P1 (done in v0.2.0) | POST and body verification | Supported requests verify integrity of the actual received body |
| Later | Signature algorithm expansion | Revisit upstream requirements before choosing ES256 or alternatives |
| P1 (done in v0.2.0) | Replay protection | Decide policy, storage and concurrency semantics; document guarantees and limitations before enabling |
| P1 (done in v0.3.0) | Agent-side signing | Documented sender API interoperable with independent implementations |
| P2 (done in v0.4.0) | Rails integration example | Clear, safe adoption guidance without a Rails dependency in the core |
| P2 | Live cross-language interoperability | Hosted issuance, GET and stock discovery verified on Ruby 3.4 and 4.0; hosted POST still open |
| P2 (done in v0.4.0) | A2A Rails integration example | Practical signed request flow without coupling the core to A2A |
| P3 | Remaining access modes | Incremental, specification-aligned support |

An injected atomic replay gate is part of the v0.2.0 POST design. No store driver or business idempotency lives in the SDK, and the GET profile is unchanged.

## Release quality gates

- Supported-profile requirements are traced to primary specifications; unsupported features are explicit.
- Tests cover normal and rejected inputs, dependency compatibility and documented security boundaries using controlled test environments.
- Supported Ruby CI is green; review findings are addressed and material unresolved risks are disclosed.
- Documentation and examples match the actual packaged Gem; clean-install and interoperability evidence is recorded.
- Authentication is distinct from application authorization, human consent and payment authorization.
- Release artifacts, version, changelog and tags agree.

## Specification tracking

Review changes to [AAuth Protocol](https://github.com/openid/aauth-protocol), [OpenID Signature Keys](https://github.com/openid/signature-keys), the [AAuth Working Group](https://github.com/openid/aauth), and relevant independent SDKs before planning a release. Current baseline: [AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html) and [Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html). Reassess the baseline rather than silently changing it. Upstream milestones are subject to change.

## Deferred

Working Group implementation-list submission and IPR signing are not current tasks. Reconsider listing when the SDK has accumulated meaningful functionality and interoperability evidence, subject to maintainer approval and applicable contribution requirements.

## Maintenance workflow

Before choosing the next task, read this document, check open issues/PRs, CHANGELOG and current implementation, and select the highest-priority unfinished item. Security or normative changes may reorder the plan. When work finishes, update the status and next action in the same PR where practical, link evidence, and record reasons for significant changes. Do not mark work complete without verification. If a patch is unnecessary, explicitly record that decision and advance the next action.
