# v0.3.0 release candidate evidence

The v0.3.0 scope is the Ed25519 Agent Identity Access profile. Existing
bodyless GET and opt-in JSON POST verification APIs stay unchanged. The
sender signs the exact request for a configured authority and returns an
immutable snapshot. Provider token issuance/validation on the sender,
automatic dispatch, application authorization and business idempotency are
not SDK features here. See [design](V0_3_0_SIGNING_DESIGN.md) and
[usage](SIGNING.md).

## Independent review

Reviewed design and implementation independently. Addressed requirements
for token freshness before and after signing, lossless frozen output,
clock rejection, redacted error/inspection/serialization, optional token
claim shapes, and transport ownership. The HTTPS example uses its own
bounded raw-header policy so that Node does not silently truncate before
validation. This is a controlled boundary, not generic Rack/proxy evidence.
Reviewed design in [#14](https://github.com/cuichangquan/aauth-ruby/pull/14)
and signer in [#15](https://github.com/cuichangquan/aauth-ruby/pull/15).
A separate review of the candidate corrected the documented 403 case and
packaged the referenced demo guide. No unresolved review blocker was found.

## Compatibility and runtime checks

- [Bilateral harness](../research/sender_wire/): Ruby-signed requests go to
  Python and Go upstream SDK verifiers, two GET and two POST cases each.
  Python and Go SDKs each sign one GET and one POST for the Ruby receiver.
  Python 3.12.16 / aauth 0.6.0 and Go 1.26.4 / aauth-go 0.3.0 passed
  all 12 cases using Ruby 3.4.13. Synthetic issuer metadata and keys are
  injected; no live issuer is inferred.
- [HTTPS demo](../examples/signed_requests/): actual loopback HTTP/1.1 over
  verified TLS through a byte-transparent TCP relay; accepts valid GET/POST,
  challenges unsigned GET, and denies a correctly signed request at the app
  policy layer. The Docker runtime has no external network.
- Existing tests and installed fixture demos run on Ruby 3.4.13 and 4.0.10
  in [release CI](https://github.com/cuichangquan/aauth-ruby/actions/workflows/ci.yml).
  CI builds from source and installs outside the checkout. The published
  v0.2.0 and locally built v0.3.0 modes are intentionally distinct.

## Known limits and publication gate

The published specification baseline remains draft 00 and the supported
overlap is not full conformance. The SDK does not assert live issuer,
HTTP/2, arbitrary L7 proxy compatibility, or production replay-store behavior.
The caller owns safe credential storage and rotation, client destination and
transport, and outgoing JSON validation. The receiving service must verify
the issuer, enforce POST replay policy and apply its own authorization.

Use the exact final candidate commit and RubyGems version when reproducing
the staged SHA-256; record the immutable public artifact after release.
Do not publish to RubyGems or create a release tag without separate approval.
