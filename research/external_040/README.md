# External interoperability record: public `aauth 0.4.0`

Run date: 2026-12-12 UTC. This checks Agent Identity Access with Ed25519, not
the full protocol. No SDK code, public API, runtime dependencies, or Gem release
changed. The tested archive was downloaded, not built from this checkout:

    a2ab9672e6cbaa7bee10e44324d77590d7320768870e7a4fa479d6f9c8993436  aauth-0.4.0.gem

## Evidence and boundaries

[Sanitized run output](2026-12-12.txt).

| Path | Result on Ruby 3.4.13 and 4.0.10 | What ran |
| --- | --- | --- |
| Hosted Sidecat Rust Agent Provider | 201 enrollment; 200 refresh | Two ephemeral test keys, with the first acting as the durable key for this run. The provider signed the returned Agent Token. |
| Python agent to local Ruby API, hosted token | GET and JSON POST: 200; exact subject and request target match | The pinned independent Python SDK signed each message. The Ruby HTTPS transport sent the HTTP/1.1 request through the installed Gem's loopback TCP relay and TLS ingress to Ruby. Ruby used a fixed snapshot of issuer metadata and JWKS fetched over HTTPS; the POST reply contained the SHA-256 of the verified bytes. |
| Hosted issuer, SDK default discovery | Direct HTTPS PASS on Ruby 3.4.13 in ARM64 Docker; not verified on Ruby 4.0.10 | A fresh stock verifier retrieved the live Sidecat issuer metadata and JWKS and accepted the signed GET without an injected transport. The earlier x86_64 cloud run returned `key_unavailable` on both versions. |
| Local negative controls | Exact issuer-allowlist rejection; exact POST replay rejection (401, no verified body) | No malformed or repeated requests were sent to a third-party API. The local replay store is a single-process test double. |
| Ruby agent to hosted Sidecat Rust and Go APIs | Both signed GETs: 200, exact issued subject | Fresh requests from `AAuth::Signer` reached the public agent-identity `/whoami` endpoints over HTTPS. Rust and Go are separate resources, not separate issuers. |
| Ruby ↔ local Python and Go, synthetic issuers | 12 accepted cases per Ruby | Each of the two external implementations accepted 2 GET and 2 POST from Ruby, and Ruby accepted 1 GET and 1 POST from each. The harness additionally checks exact body bytes in both incoming POST cases. The local matrix exchanges request snapshots, not network traffic. |

**Direct discovery follow-up:** On ARM64 Docker, Ruby 3.4.13 with
OpenSSL 3.0.22, with proxy variables unset, accepted one signed GET with a live
Sidecat-issued Agent Token using the SDK's unmodified default transport.
The same-origin discovery and JWKS endpoints also independently returned HTTP
200 in that environment. This pass is separate from the loopback HTTPS route in
the harness, which still uses the captured snapshot. See the
[sanitized result](2026-12-12.txt#L65).

**Not verified:** default direct discovery on Ruby 4.0.10, outbound POST to
a hosted Resource (the identity endpoints only document GET), an externally
hosted agent calling a deployed Ruby API, and production-issued credentials.
The earlier cloud environment could not resolve the issuer directly; its
default verifier returned `key_unavailable`. Its hosted calls and snapshot
download used the environment's HTTPS proxy. The snapshot was only a lab
control, not a recommendation to substitute static keys or change the SDK's
default transport. No certificate verification was disabled.

## Compared implementations and specifications

- The [OpenID WG resource list](https://github.com/openid/aauth/blob/main/resources.md)
  links the [Sidecat public sandbox](https://aauth.sidecat.dev/servers.html).
  Its [anonymous quickstart](https://aauth.sidecat.dev/quickstart.html) explicitly
  invites use of a generated key. Script opt-in creates one in-memory enrollment
  and one refresh: `hwk` enrollment, then `jkt-jwt` refresh with a distinct
  confirmation key. The provider accepts Ed25519 or ES256 durable keys; this
  check uses only Ed25519. The provider documents enrollment state until restart
  and a one-hour token. No user account, personal data, terms acceptance, Person
  Server flow, deployment, or request to its report service.
- Sidecat lists hosted Rust `0.1.0-alpha.29` (tag commit
  `b60eac37fe686b7069e0d464254acf7564c071c5`) and Go `ad34a9a`. The
  [Rust Agent Provider release](https://gitlab.com/sidecat-dev/aauth-rust/-/blob/v0.1.0-alpha.29/crates/aauth-rust-agent-provider/README.md)
  pins AAuth editor snapshot `70d67375` and Signature Keys `69f5ba26`.
  These are not WG draft 00. Hosted versions are operator-reported.
- Local: [Python `aauth 0.6.0` and `aauth-signing 0.3.0`](https://github.com/christian-posta/aauth-python-library/tree/d2950a29d866691e4143ad106250e54f14b5cc80),
  Protocol -11; [Go `aauth-go v0.3.0`](https://github.com/aauth-dev/aauth-go/tree/v0.3.0),
  Protocol -11, Signature Keys -09, Bootstrap -02. The stock harness is reused
  unchanged, with pinned dependencies. It tests their Ed25519 overlap rather
  than translating headers or tokens.
- The alternative [apd sandbox](https://agentprovider.dev/docs/sandbox.html)
  documents synthetic Ed25519 enrollment and short-lived tokens on older drafts.
  This host got HTTP 503 for its docs and no successful issuance was verified,
  so it is not counted as a tested provider.
- Baseline: [AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
  §11.3 and [OpenID Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html)
  with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) and
  [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530). Ed25519 is mandatory in
  that profile; ES256 is recommended and is not supported here. The upstream
  algorithm change [#23](https://github.com/openid/aauth-protocol/pull/23) and
  JWKS greasing proposal [#24](https://github.com/openid/aauth-protocol/pull/24)
  were open at review. No reason to add algorithms or loosen verification here.
  Ruby keeps the legacy GET error mapping, a fixed signed-component profile
  (no metadata-driven negotiation), and opt-in JSON POST with signed digest
  and content type and an atomic host-supplied replay claim. Optional general
  replay policy or access-mode negotiation is not implied by this result.

## Reproduce

Linux x86_64; Ruby 3.4.13/4.0.10, Python 3.12.16, uv 0.13.13, Go 1.26.4,
Node 24.24.0 and OpenSSL 3.5.10. Prerequisites: Git, curl, shasum, these
runtimes and network access to fetch dependencies. No machine-wide installation
is needed by the scripts. Set absolute executable paths `RUBY34` and `RUBY40` to
Ruby installations with `gem` alongside them. Run from the root of this checkout:

```sh
set -eu
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git clone --quiet https://github.com/christian-posta/aauth-python-library.git "$work/python"
git -C "$work/python" checkout --quiet --detach d2950a29d866691e4143ad106250e54f14b5cc80
(cd "$work/python" && uv sync --frozen --python 3.12.16 --no-dev \
  --no-install-project --no-install-package aauth-signing)
(cd research/sender_wire/go-sdk && GOTOOLCHAIN=local go build -mod=readonly -o "$work/go-interop" .)
export PYTHONPATH="$work/python:$work/python/aauth-signing"
export PYTHON="$work/python/.venv/bin/python"
export GO_INTEROP="$work/go-interop"
for series in 34 40; do
  case "$series" in 34) ruby="$RUBY34";; 40) ruby="$RUBY40";; esac
  sh research/external_040/install-public.sh "$ruby" "$work/gem$series"
  GEM_HOME="$work/gem$series" RUBY_BIN="$ruby" AAUTH_EXPECTED_VERSION=0.4.0 \
    AAUTH_INTEROP_MODE=installed sh research/sender_wire/run.sh
done
```

The local matrix needs no further Internet access after preparation. The live
probe is deliberately not part of CI. Use it only when the sandbox's published
quickstart still permits synthetic enrollment, and only if your organization
allows the connection. It performs positive calls, never retries automatically,
keeps keys and tokens off logs and command line, and does not follow redirects.
Do not supply real tokens or change the fixed target list.

```sh
"$PYTHON" research/external_040/sidecat.py --public-sandbox \
  --ruby "$RUBY34" "$work/gem34" --ruby "$RUBY40" "$work/gem40"
```

Expected: HTTP 201/200 for enrollment/refresh, local GET and POST plus both
negative controls per Ruby, and two hosted HTTP 200 responses per Ruby.
`LIMIT ... direct issuer discovery unavailable` is an explicit scoped limitation,
not a default-discovery pass. Retain a failure or unavailable status in the
record if the public service changes; do not strip validation to obtain a pass.
