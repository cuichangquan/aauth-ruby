# Development Roadmap

Last updated: 2026-12-11

## Goal

Become the first-choice independent Ruby SDK for Agent Auth (AAuth) as the protocol matures. Prioritize security, specification fidelity, interoperability, ease of adoption, and maintainability. Keep the core independent of Rails and other agent SDKs.

This is a living plan, not a release commitment or a claim of protocol conformance. Version assignments are provisional.

## Current baseline

v0.1.0 is published. The documented profile covers resource-side Agent Identity Access, bodyless GET, Ed25519 Agent Token and HTTP signature verification, configured trusted issuers, issuer discovery, bounded JWKS caching, and a Docker price-lookup example. Ruby 3.4 and 4.0 are supported. The demo uses in-process responses and injected discovery; earlier Python fixtures cover only the overlapping draft profile. See [README](README.md), [CHANGELOG](CHANGELOG.md), and [Phase 1 research](research/phase1/).

## Next action (P0)

- [ ] Independently review v0.1.0 security and specification coverage against the pinned drafts.
- [ ] Verify the published Gem in a clean environment on both supported Ruby series; run the five Docker example cases and record results, including exact version and source.
- [ ] Review documented limits, dependencies, CI and release metadata; correct any stale installation instructions.
- [ ] Record findings and decisions in an issue or review PR. Resolve release-blocking findings before feature expansion. Publish a patch only if warranted; otherwise proceed to v0.2.0.

The roadmap itself does not constitute an audit or evidence that these checks have passed.

## Release sequence

| Target | Priority | Scope | Status |
| --- | --- | --- | --- |
| v0.1.0 | — | Initial Agent Identity Access verification | Released |
| v0.1.x | P0 | Quality, security, specification alignment and published-package checks | Next |
| v0.2.0 | P1 | POST and signed content-digest verification; ES256 support | Planned |
| v0.3.0 | P1 | Agent-side request signing SDK | Planned |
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
| P1 | POST and body verification | Supported requests verify integrity of the actual received body |
| P1 | ES256 | Tested interoperability for the additional algorithm |
| P1 | Replay protection | Decide policy, storage and concurrency semantics; document guarantees and limitations before enabling |
| P1 | Agent-side signing | Documented sender API interoperable with independent implementations |
| P2 | Rails integration example | Clear, safe adoption guidance without a Rails dependency in the core |
| P2 | Live cross-language interoperability | Versioned evidence from controlled test environments |
| P2 | A2A Rails integration example | Practical signed request flow without coupling the core to A2A |
| P3 | Remaining access modes | Incremental, specification-aligned support |

Replay protection is a cross-cutting P1 item: evaluate during v0.2.0 planning and settle its guarantees before recommending state-changing use. Its exact release assignment is not yet fixed.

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
