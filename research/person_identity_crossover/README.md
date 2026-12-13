# Person Identity: Ruby / Sidecat Go crossover

This fixture uses an unmodified [Sidecat Go SDK](https://gitlab.com/sidecat-dev/aauth-go)
pinned at `v0.0.0-20261123083557-ca7b1026f01e`, with dependency hashes in
`go.sum`. See `LICENSE.sidecat-go` for the original example used as a basis.

One Go AP issues two synthetic Agent Tokens tied to distinct Ed25519 keys.
The Go and Ruby Agent clients separately issue signed POST requests to the
Go PS and obtain live **within the fixture** Person Tokens. Each client then
sends a signed GET and a signed UTF-8 JSON POST to the other SDK's Resource.
The tests assert the exact directed `(PS issuer, person subject)` and the
exact bytes admitted as POST body. The Resource is not given the Agent or
PS private signing keys; a fresh Ruby Agent key is sent only to its own
test process over the private stdio bridge.

All hosts are reserved `.example` names with explicit in-process routes.
The Go/Ruby bridge does not open sockets or fall back to public networking.
This demonstrates positive interoperability over the common wire subset
of draft 00 and the pinned pre-WG Go peer for immediate issuance, GET and
JSON POST. It does not establish interoperability for deferred approval,
actual TLS (separate Rails demo), live or production PS, durable
revocation/replay, Auth Token grants, or conformance to the complete draft.

## Verify an exact archive with Docker

Copy all files in this directory into a new temporary build context, add
the independently reviewed Gem as `aauth.gem`, and use its verified digest
(not one computed from an untrusted archive):

```sh
docker build --build-arg RUBY_VERSION=3.4.13 \
  --build-arg AAUTH_EXPECTED_VERSION=0.6.0 \
  --build-arg AAUTH_ARCHIVE_SHA256="$REVIEWED_GEM_SHA256" \
  -t aauth-person-crossover:3.4.13 .
docker run --rm --network none aauth-person-crossover:3.4.13
```

Repeat for `4.0.10`. Build fetches the pinned dependencies and checks the
Gem and its runtime dependencies. The container is not given an SDK
checkout and executes the installed Gem as an unprivileged user.

For a local installed-Gem run, use Go 1.26.4, a supported Ruby version,
and a private GEM_HOME. Run `GOTOOLCHAIN=local go mod download` in this
directory to populate the Go cache, then run
`AAUTH_EXPECTED_VERSION=0.6.0 bash ./run.sh`. The script stages only harness
files outside the repository, sets `GOPROXY=off` and uses your Ruby's
installed Gem. No synthetic credentials are printed.
