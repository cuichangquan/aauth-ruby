# Person Identity smoke in an external Go implementation

This is the positive, in-process smoke exercised with Go 1.26.4 / Linux amd64
and Sidecat Go `v0.0.0-20261123083557-ca7b1026f01e` (full source commit
`ca7b1026f01ea7bed27b7a45935951be1473567b`). The pinned module ZIP
SHA-256 is `0c9fb59c72321f5630ce92f1b1a7b618cec4009eca788fbc69dc86f95d57d4f5`;
`go.sum` pins its Go module hashes. Its upstream protocol
source pins are AAuth `70d67375deb0bb002af7da0711fc58f6e8926e7e` and
Signature Keys `69f5ba2647be848feed043fb6d8b0790e43cd0b6` (pre-WG).
The probe was adapted from the upstream three-party example (MIT notice in
[LICENSE.Sidecat](LICENSE.Sidecat)); it does not modify the peer SDK or exercise
an Auth Token. The Agent endpoint, PS endpoint and Resource are all fake .example
hosts dispatched in memory. No network connection occurs in the executable.

With Go 1.26.4, from this directory:

```sh
GOTOOLCHAIN=local go mod download
GOTOOLCHAIN=local GOPROXY=off go run -mod=readonly .
```

Expected:

```text
PASS verified GET https://person.example person-123
PASS verified POST https://person.example person-123
```

The unmodified Go client makes a signed Agent Token request. The local PS
issues a Person Token; the Go Resource verifies two signed requests, the
directed identity and exact JSON POST bytes. This does not verify a Ruby
Person flow, a production PS, user consent, actual TLS, or all draft 00
requirements. [Deterministic wire fixtures](../person_identity_wire/README.md)
are separately generated and verified with Go's standard library.

Compared with the older pre-WG source, draft 00 §7.1 explicitly caps
Person Token expiry by the earliest expiration of all Agent Tokens presented
(including the optional subagent token). This harness uses a single Agent
Token. The Go client also exposes a narrower set of optional request fields
than draft 00. Neither subagent nor general optional-field support is proven.
