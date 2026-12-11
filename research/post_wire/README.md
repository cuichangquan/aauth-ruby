# Independent and upstream POST wire fixtures

The two standalone deterministic offline signers use published AAuth Protocol and
Signature Keys draft 00 with RFC 9421/9530. They are not Ruby-derived signatures
and are not claims of interoperation with all upstream SDK APIs.

- Python 3.14.3 and OpenSSL 3.6.2: `python3 research/post_wire/python_signer.py`
- Go 1.24.4: `go run research/post_wire/go_signer.go`

Redirect standard output to separate temporary files and compare to
`examples/post_wire/fixtures/{python,go}_post.json`. Deterministic seeds are
test-only; no real keys, external transport, registry publication, or API
credentials are used. In Docker the packaged smoke reads only the committed
fixture JSON; the generators are optional developer tools.


The other two samples are generated through independent upstream SDK APIs,
pinned to a draft -11 overlap profile:

- Python 3.11.15, `aauth==0.6.0`, `aauth-signing==0.3.0`:
  `python research/post_wire/python_sdk_signer.py` in an isolated pinned environment.
- Go 1.26.4, `github.com/aauth-dev/aauth-go v0.3.0`:
  `cd research/post_wire/go-sdk && go run .` after fetching the pinned modules.
  Go records the SDK's actual creation timestamp as the fixture verification
  clock, so regeneration at a different time legitimately changes the bytes.

These tests cover Ed25519 Agent Identity Access with signed POST body fields,
not broad SDK or draft conformance. Neither template talks to a live issuer.
