# Development Roadmap

Last updated: 2026-12-12

## Goal

Become the first-choice independent Ruby SDK for Agent Auth (AAuth) as the protocol matures. Prioritize security, specification fidelity, interoperability, ease of adoption, and maintainability. Keep the core independent of Rails and other agent SDKs.

This is a living plan, not a release commitment or a claim of protocol conformance. Version assignments are provisional.

## Current baseline

[v0.3.0](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.3.0) is published on
[RubyGems](https://rubygems.org/gems/aauth/versions/0.3.0). It adds Ed25519 request
signing to the existing receiver API. The public archive matched the approved
SHA-256 and passed clean-install verification on Ruby 3.4.13 and 4.0.10.
See the [signing guide](docs/SIGNING.md) and [verification record](docs/V0_3_0_RELEASE_EVIDENCE.md).

## Next action (patch release)

**Decide whether to publish the v0.3.1 candidate.** The patch corrects guidance
distributed in the Gem and adds release checks. It preserves observable GET and
POST responses; see the [compatibility decision](docs/V0_3_1_COMPATIBILITY.md)
and [release checklist](docs/RELEASING.md). No registry publication or release tag
before maintainer approval. Review the separate [v0.4.0 design draft](https://github.com/cuichangquan/aauth-ruby/pull/18) before implementing it.

## Next action (P2)

**Design the v0.4.0 Rails adoption example and live interoperability checks.**
Start with a minimal API example that keeps the SDK Rails-independent. Prove
that trusted ingress preserves raw targets, singleton headers and exact body
bytes, and that a shared atomic store enforces POST replay policy. Treat live
issuer interoperability and the A2A integration example as separate acceptance
checks; do not infer them from synthetic fixtures. Recheck
[upstream PR #23](https://github.com/openid/aauth-protocol/pull/23) before adding
algorithms or widening the supported profile.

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
| v0.3.1 | Patch | Packaged guidance, response contracts and installed-Gem interoperability checks | Unpublished candidate |
| v0.4.0 | P2 | Rails adoption example, live interoperability and A2A integration example | Planned |
| v0.5.0 | P3 | Resource-Managed Access | Planned |
| v0.6.0 | P3 | Person Identity Access | Planned |
| v0.7.0 | P3 | PS Authorization | Planned |
| v0.8.0+ | P3 | Federated Authorization and relevant extensions | Planned |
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
| P2 | Rails integration example | Clear, safe adoption guidance without a Rails dependency in the core |
| P2 | Live cross-language interoperability | Versioned evidence from controlled test environments |
| P2 | A2A Rails integration example | Practical signed request flow without coupling the core to A2A |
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
