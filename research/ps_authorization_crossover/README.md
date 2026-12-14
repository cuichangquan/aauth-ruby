# PS Authorization Ruby / aauth-go wire crossover

This offline harness uses the independent
[aauth-dev/aauth-go peer](https://github.com/aauth-dev/aauth-go/tree/ae3796e3d77803aae5b542fb89aa96288d9c5190)
at exact commit `ae3796e3d77803aae5b542fb89aa96288d9c5190` and its
unchanged `go.mod` dependency versions and `go.sum` checksums. The peer
documents its coverage against pre-WG draft -11, not OpenID draft 00.

The Ruby Agent verifies the synthetic challenge and PS response, then signs
GET and JSON POST trial requests with the resulting Auth Token. The Go SDK's
`VerifyAndExtractAuth` verifies JWT trust, the request signature and POST
integrity; the harness asserts the PS issuer, directed subject, exact scope,
and original UTF-8 body bytes. Then the Go SDK's `SignRequest` signs both
methods using the same grant, and the Ruby Resource independently verifies
and admits both. The Go key resolver trusts only the fixture PS signing key;
the Ruby SDK receives only the appropriate public discovery material. The
fixed example keys are public and must never be deployed. Fixture JWTs are
re-signed against the current clock to exercise the unmodified Go signer.

The Go SDK does **not** issue an Auth Token in this test; both sides consume
the same synthetic grant. This is not evidence of Go PS issuance, key
discovery over real HTTPS, shared revocation/replay stores, or live-service
interoperability. At this pin Go's `readPending` rejects a locationless
application `202` rather than treating it as the held invocation's final
result under [draft 00 §11.8.2](https://openid.net/specs/aauth-protocol-1_0-00.html#section-11.8.2).
We do not weaken Ruby handling or claim Go coverage of deferred delivery.

## Reproduction

Prepare Go 1.26.4, Ruby 3.4.13 or 4.0.10, a clean local checkout of the exact
Go commit above, and a cache populated from its version-pinned dependencies
(e.g., `go mod download` in that checkout). Then run from this directory:

```sh
bash run.sh /path/to/aauth-go
```

The harness builds in an automatically removed private temporary directory
with Go tooling network access disabled. Its runtime connects the processes
by pipes only; no sockets or public endpoints are used. For a verified
installed Gem, set `AAUTH_EXPECTED_VERSION` to its exact version and unset
`AAUTH_SOURCE`. A standalone run also needs the independent JSON fixture:
set `AAUTH_FIXTURE` to a trusted copy of
`../ps_authorization_wire/ps_authorization.json`. The bridge emits only the
four case labels to the terminal and no tokens, keys or signed headers.
