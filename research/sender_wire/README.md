# Sender/receiver interoperability: upstream Python and Go

This offline harness exercises both directions using the SDK APIs, not a
matching Ruby verifier as the only oracle. It uses synthetic test keys, a
reserved local-only authority (`shop.example`), no live issuer and no API
requests. The Python and Go implementations target draft -11; this is only
evidence for the overlapping Ed25519 Agent Identity Access wire profile,
not whole-draft conformance or production transport security.

- Ruby sender → Python `RequestVerifier` and Go `VerifyAndExtractAgent`: two
  GET and two POST requests for each verifier, including exact raw escaped
  paths, repeated query fields, and a UTF-8 JSON body with whitespace.
  Upstream verifies the Agent Token against an injected synthetic issuer
  key, the HTTP signature and the body digest. The Ruby program uses the
  SDK to sign; Python issues the synthetic Agent Token beforehand.
- Python `AgentRequestSigner` and Go `SignRequestCovering` → Ruby
  `Verifier`: one GET and one POST request from each upstream SDK with
  explicit signed body coverage, an injected issuer JWKS and checks on
  verified identity and exact POST bytes.

Setup (network required for dependencies; Ruby and its declared runtime
dependencies must already be available):

```sh
set -eu
work=$(mktemp -d)
root=$PWD
git clone https://github.com/christian-posta/aauth-python-library.git "$work/python"
pin=d2950a29d866691e4143ad106250e54f14b5cc80
git -C "$work/python" checkout --detach "$pin"
test "$(git -C "$work/python" rev-parse HEAD)" = "$pin"
(cd "$work/python" && uv sync --frozen --python 3.12.16 --no-dev --no-install-project --no-install-package aauth-signing)
(cd "$root/research/sender_wire/go-sdk" && go build -mod=readonly -o "$work/aauth-go-interop" .)
PYTHONPATH="$work/python:$work/python/aauth-signing" \
  PYTHON="$work/python/.venv/bin/python" GO_INTEROP="$work/aauth-go-interop" \
  "$root/research/sender_wire/run.sh"
```

The Python source versions are `aauth 0.6.0` and `aauth-signing 0.3.0`;
the upstream lockfile pins dependencies. Go verifies with
`github.com/aauth-dev/aauth-go v0.3.0` and the accompanying `go.sum`.
Use a synchronized local system clock: the harness generates short-lived
Agent Tokens and signatures at runtime. The wrapper removes its temporary
synthetic credentials on exit; remove the separate dependency setup folder
when finished. Tests do not involve actual issuer discovery or HTTP
transport; see the project ingress examples for separate transport evidence.
