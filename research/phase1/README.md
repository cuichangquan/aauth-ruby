# Phase 1 · Can Ruby verify requests signed by an AAuth agent?

**Yes, for the four GET requests tested.** Ruby 3.4.13 and 4.0.10 recovered the same issuer and agent ID from a Python implementation. Both rejected a change from three to four bags of tea after signing. A separate request signed for four bags succeeded.

This checks the source and integrity of a price lookup. It establishes no permission to make a purchase. This directory contains an offline experiment. It does not expose a gem API or a running service.

## Run the experiment

Use a Ruby version below with Bundler, OpenSSL with Ed25519 support, and a C compiler for native dependencies. Start at the repository root.

```sh
cd research/phase1
export BUNDLE_FROZEN=true BUNDLE_VERSION=system
bundle install
bundle exec ruby verify.rb
```

Installation needs access to RubyGems. The test itself runs offline, exits nonzero on a mismatch, and prints JSON with `checks_passed` equal to 15. The two [recorded runs](evidence/) include the runtime and fixture digest. To rebuild the data with Python, follow [PYTHON.md](PYTHON.md). No Python installation is needed for the Ruby check.

## Results on 2026-12-11

| Environment | Bundler | OpenSSL | Result |
| --- | --- | --- | --- |
| [MRI 3.4.13 on Linux x86-64](evidence/ruby-3.4.13.json) | 2.6.9 | 3.5.10 | 15 of 15 |
| [MRI 4.0.10 on Linux x86-64](evidence/ruby-4.0.10.json) | 4.0.20 | 3.5.10 | 15 of 15 |

Both MRI builds used the [official source archives](https://www.ruby-lang.org/en/downloads/releases/) with their published SHA-256 checksums. Both runs used the same [locked dependencies](Gemfile.lock) and identical [Python fixtures](fixtures.json). The snapshots contain synthetic public data only.

| Checks | Expected and observed result |
| --- | --- |
| Four independently signed requests | Quantities 3 and 4, no query, and a query with an encoded slash and repeated fields all verified as `aauth:buyer@provider.example` from `https://provider.example`. |
| Three changes to a signed target | Changing quantity or reordering repeated parameters failed signature verification. Adding an uncovered query failed the coverage check. |
| Four signature time boundaries | At 60 seconds in either direction the signature passed. At 61 seconds it failed as stale or ahead of the clock. |
| Two JWT checks | The JWT failed with the wrong provider key and at the exact expiration instant. The expiry check runs separately from the HTTP time window. |
| Two header cases | A completely unsigned request selected the challenge path. When a second label appeared first, only the signature selected by `Signature-Key` determined the result. |

## What the trial establishes

The [Python implementation](PYTHON.md) targets IETF draft -11. The [requirements review](specs.md) uses the OpenID draft 00 publications. The trial covers the shared Agent Token format and Ed25519-signed GET requests with the `jwt` scheme and a `created` parameter. The different draft numbers make broader compatibility a separate question.

1. Read the single key label and compact JWT with `fast-sfv`. Use the label to select the matching HTTP signature in Linzer.
2. Require the exact `Ed25519` identifier. Verify the JWT against the fixture's provider key using `jwt` with `jwt-eddsa`. Check the expected fixture claims and expiration using the fixture clock.
3. Convert the verified `cnf.jwk` into an Ed25519 public key for Linzer. Use an in-memory Net::HTTP request to verify the original path, query and headers. No request goes to the example host.

## Proposed decisions for the next phase

- Keep both Ruby series in the first CI matrix. Evaluate the [tested dependency set](dependencies.md) behind internal adapters. The exact pins belong to this experiment.
- Keep the core independent of Rails and Rack. Accept the raw request target, original authority and HTTP fields. A parsed parameter map can lose encoding, repetitions and order.
- Start with a bodyless GET, configured issuers and Ed25519. Return a verified issuer and agent ID to application policy only after both signatures pass. Keep the distinction between an unsigned challenge, invalid verification and an application denial.
- Keep `aauth` as the proposed gem name. The [RubyGems lookup](https://rubygems.org/api/v1/gems/aauth.json) returned HTTP 404 on the review date. Recheck before release. No name has been reserved.

## Remaining work

The experiment fixes the provider keys, clock, subject and issuer. It accepts only the fixture shape and does not process arbitrary input. It lacks live discovery, network safeguards, key rotation, caching, revocation handling, additional signature parameters, a complete error model and application authorization. Those need separate implementation and tests before release. No conformance or production-readiness claim is made.
