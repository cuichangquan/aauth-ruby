# v0.10.0 quality verification (candidate)

Baseline: published v0.9.0, tag/build commit
`7f06d14de7480a9665dfd10ebf8825dfa925f6ca`. Downloaded from RubyGems on
2026-12-23: 177,664 bytes, SHA-256
`1a38f889370aca9139a7e33e16603825435d3d7167839f3d0fef4f3283a59517`,
matching the release record. Package verification passed; all 100 packaged
files match the exact tagged source byte for byte. The public latest-version API returned 0.9.0.
This candidate changes tests, examples and release metadata, not SDK
verification behavior or runtime dependencies.

## Reproduction and measured results

Use Ruby 3.4.13 and 4.0.10 with the locked dependencies:
`bundle exec ruby -Ilib -e 'Dir["test/*_test.rb"].sort.each { |f| require_relative f }'`.
Both source suites passed in disposable Ruby bookworm Docker containers:
220 tests, 0 failures, errors or skips on each. Assertion counts were 2102
and 2135 respectively for the final source runs (randomized seed may affect
these counts). The new tests cover wrong held identity, audience, issuer,
PS, Agent key, scope and Person Token, before claim and after completion,
and both revocation and host policy withdrawal after a committed claim and
after a callback. Wrong binding
is denied and no stored result is disclosed. The initial revocation
prevents execution even after consuming the claim; later valid observation
does not allow stealing that claim. Revocation during the callback cannot
undo it, but suppresses disclosure. Existing tests cover overlap, competing
grant, expiry, store failures and uncertain outcomes.

The [federation archive workflow](../.github/workflows/federated-authorization.yml)
and [example](../examples/federated_authorization/README.md)
describe the strict package checker and isolated HTTPS demo. A preliminary
0.10.0 archive built with `gem build --strict aauth.gemspec` passed
`ruby script/check_candidate.rb FILE 0.10.0 0.9.0`.
After independent review fixes, its SHA-256 was
`75b6af32cf82da8f1a8ce709a348bf64a788cb6cbec0d049e44d95fe26426cd9`
(preliminary only, not the final merged artifact). Its bytes were verified before installation in separate Ruby 3.4.13 and
4.0.10 Docker images using no source mount for the HTTPS demo. Both passed
the existing immediate authorization paths, plus held GET and UTF-8 JSON
POST: zero business callbacks before approval, one after approval per
invocation, no additional callback on recovery, identical result bytes,
and exactly one business POST. Counters observe every business-path
request before authorization and distinguish normal preview from held
callback; the two result polls must match method, authority and target. The GET result carries no POST digest.
The recovery simulates losing the already received TLS response at the
Agent state-machine boundary, not a TCP failure.

Independent Go crossover: Sidecat
`ca7b1026f01ea7bed27b7a45935951be1473567b` (pinned in
`research/federated_interop/go.mod`), Go 1.26.4 Docker build.
Both Ruby versions passed the installed preliminary candidate using
`AAUTH_EXPECTED_VERSION=0.10.0 ruby research/federated_interop/bridge.rb PEER`
in a separate read-only container without external network. Ruby PS to
Go AS issuance used actual verified loopback TLS; Go-to-Ruby Resource GET
and JSON POST and reverse Go PS/Ruby AS wire exchanges used process pipes.
See the [harness](../research/federated_interop/README.md) for scope and
reproduction. These are independent immediate wire paths, not Go deferred
approval or held delivery. Hosted approval/hold: NOT_RUN. The current [operator README](https://gitlab.com/sidecat-dev/aauth-hosted/-/raw/main/README.md) still pins Go ad34a9a and conformance db48927a3ec7e074e89c9c7851e415ca8c0eb887. Its [Go deployment fixture](https://gitlab.com/sidecat-dev/aauth-conformance/-/raw/db48927a3ec7e074e89c9c7851e415ca8c0eb887/deployments/aauth-go/main.go) grants read-only immediately, the federated PS consent callback returns nil, and the Resource configures protected echo without opt-in hold. No documented public synthetic delayed control was found. No live hosted traffic was sent in this pass; local four-party TLS and independent Go immediate paths are the separate alternatives. Historical hosted 0.8.0 immediate issuance/read remains distinct.

## Limits and release gates

This pass preserves draft 00 and the existing signature profile; account
binding changes in upstream PR #32 remain separate. The trusted Host must
enforce policy against verified person/scope and configure request origin,
atomic claims, durable business idempotency and result storage. No
cryptographic binding of a grant to one invocation is promised before
its first accepted claim; the SDK does not provide production consent,
revocation feeds, a distributed exactly-once guarantee or payments.
Only synthetic controlled data and loopback services were used.

Final CI, independent review, merged source identity, candidate archive
digest and public archive verification are separate release gates. No
release or production deployment is claimed by this preliminary record.

## Independent review

An independent static review found that the first candidate counted only
policy-admitted business requests; a duplicate outside that branch could
have been missed. The revised HTTPS example counts all business-path
requests before policy evaluation, asserts zero ordinary-preview delta,
and binds both result retrieval GETs to their exact authority and target.
Additional tests separately exercise host-policy withdrawal after claim
and after callback. Independent re-review of the revised candidate found
no material unresolved issues. The review was static; Docker runs above
are separate measured evidence.
