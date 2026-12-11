# Phase 1 · Ruby dependencies

Reviewed on 2026-12-11 for Ruby 3.4 and 4.0. The first three choices below ran together in the [offline trial](README.md). The comparison also uses published metadata, tagged source and upstream CI configuration.

## Candidate selection

| Layer | Candidate | Reason and limit |
| --- | --- | --- |
| HTTP Message Signatures | [linzer 0.8.2](https://github.com/nomadium/linzer/blob/v0.8.2/README.md) | Implements RFC 9421 and Ed25519, with a low-level verifier and [label selection](https://github.com/nomadium/linzer/blob/v0.8.2/lib/linzer/signature.rb). [Ruby ≥ 2.7](https://rubygems.org/gems/linzer). The Net::HTTP adapter preserved the raw queries in the trial. |
| Structured Fields | [fast-sfv 0.2.1](https://github.com/jetpks/fast-http-fields/blob/sfv-v0.2.1/gems/sfv/README.md) | Pure Ruby RFC 9651 dictionary parsing and serialization for `Signature-Key`. [Requires Ruby ≥ 3.4 and RubyGems ≥ 3.5.3](https://github.com/jetpks/fast-http-fields/blob/sfv-v0.2.1/gems/sfv/fast-sfv.gemspec). |
| Agent Token | [jwt](https://rubygems.org/gems/jwt) with [jwt-eddsa 2.0.0](https://github.com/jwt/ruby-jwt-eddsa/blob/v2.0.0/README.md) | Supports the exact `Ed25519` JOSE name. [Requires Ruby ≥ 2.5, jwt ≥ 2.9 and ed25519](https://github.com/jwt/ruby-jwt-eddsa/blob/v2.0.0/jwt-eddsa.gemspec). The native ed25519 extension built on both tested Linux runtimes. |
| Alternative HTTP verifier | [http_message_signatures 0.2.0](https://rubygems.org/gems/http_message_signatures) | Implements RFC 9421 and Ed25519. Its Ruby ≥ 4.0 requirement excludes it as a shared dependency for this target. |

The tagged CI matrices for [linzer](https://github.com/nomadium/linzer/blob/v0.8.2/.github/workflows/main.yml), [fast-sfv](https://github.com/jetpks/fast-http-fields/blob/sfv-v0.2.1/.github/workflows/ci.yml) and [jwt-eddsa](https://github.com/jwt/ruby-jwt-eddsa/blob/v2.0.0/.github/workflows/test.yml) all include both Ruby versions. Our [two runs](evidence/) used the same Gemfile.lock.

## Checks before adoption

1. [Linzer depends on Starry](https://github.com/nomadium/linzer/blob/v0.8.2/linzer.gemspec), which documents [RFC 8941](https://rubygems.org/gems/starry). Keep each header under one parser. Parse `Signature-Key` using fast-sfv and select its label in Linzer. The extra-label check passed with the original covered field value. The limited GET trial cannot establish full RFC 9651 support.
2. Require the exact `Ed25519` identifier in the JWT header, selected issuer JWK and `cnf.jwk`. Restrict JWT verification to this algorithm. The extension also accepts `EdDSA` when configured, and a JWK missing `alg` can trigger library defaults that [draft 00 §11.3.1](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.3.1) disallows.
3. Keep AAuth claim checks, required component coverage and the two-sided time window in the AAuth layer. Additional tests should include optional signature parameters and strict recognition of each supported field type.
