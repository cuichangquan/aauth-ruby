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

[Bidirectional interop CI](../../.github/workflows/interop.yml) runs this
12-case suite twice per Ruby version: once from the checkout and once against
the installed Gem built from the same commit. It runs on pull requests,
main updates, and manual dispatch. This suite is separate from the packaged
fixed POST fixtures, unit tests, and HTTPS integration demo.

### Prepare the independent implementations

Network access is needed for dependency setup. CI uses Ruby 3.4.13 and 4.0.10,
Python 3.12.16, uv 0.13.14 and Go 1.26.4. Ruby and its declared runtime
dependencies must be available. Run these commands from the checkout root:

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
export PYTHONPATH="$work/python:$work/python/aauth-signing"
export PYTHON="$work/python/.venv/bin/python"
export GO_INTEROP="$work/aauth-go-interop"
AAUTH_INTEROP_MODE=source "$root/research/sender_wire/run.sh"
```

The Python source versions are `aauth 0.6.0` and `aauth-signing 0.3.0`;
the upstream lockfile pins dependencies. Go verifies with
`github.com/aauth-dev/aauth-go v0.3.0` and the accompanying `go.sum`.
Use a synchronized local system clock: the harness generates short-lived
Agent Tokens and signatures at runtime. The wrapper removes its temporary
synthetic credentials on exit; remove the separate dependency setup folder
when finished. Tests do not involve actual issuer discovery or HTTP
transport; see the project ingress examples for separate transport evidence.


### Test a particular Gem archive without building a replacement

Keep the same independent implementations prepared above. With the Ruby
version being tested active on PATH, set the archive to an absolute path
and pin its intended version before installing it. If testing a release
candidate or a published archive, compare the archive SHA-256 to the
approved value **before** installing it. The CI definition records exact
versions and checksums for the two runtime dependency archives.

```sh
archive=/absolute/path/to/aauth-0.3.1.gem
export AAUTH_EXPECTED_VERSION=0.3.1
export GEM_HOME="$work/installed"
export GEM_PATH="$GEM_HOME"
(
  cd "$work"
  # Fetch in networked setup, or instead stage these same two pinned archives.
  gem fetch --clear-sources --source https://rubygems.org -v 0.3.0 base64
  gem fetch --clear-sources --source https://rubygems.org -v 0.2.1 fast-sfv
  printf '%s  %s\n' \
    27337aeabad6ffae05c265c450490628ef3ebd4b67be58257393227588f5a97b base64-0.3.0.gem \
    e8c1b94bea1ed728e48909da4f89162d212ec948f614565aba09b09d6db4be15 fast-sfv-0.2.1.gem |
    sha256sum --check
  gem install --local --no-document base64-0.3.0.gem fast-sfv-0.2.1.gem "$archive"
)
AAUTH_INTEROP_MODE=installed "$root/research/sender_wire/run.sh"
```

Repeat with a **new** isolated GEM_HOME for the other Ruby version while
using the same unmodified Gem file. Installed mode starts Ruby in a temporary
working directory with no checkout load path or inherited RUBYLIB/RUBYOPT.
Each Ruby process checks and reports the activated version and real loaded
entrypoint; mismatched activation or origin fails before signature checks.
Logs show the result of each synthetic case and each direction, without
printing credentials or signature headers.
