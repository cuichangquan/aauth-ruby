# Three-party PS Authorization with Rails

This offline-at-runtime Docker demo uses only synthetic identities, keys, orders,
and consent. The Agent gets a Person Token from a fixture Person Server (PS),
then obtains an Auth Token for the explicitly published demo scope `orders:read`.
The Resource must still look up the verified (PS issuer, person subject) pair and
enforce both ownership and the operation. A signed JWT alone does not permit a
database read or any action. This demo performs no purchase, payment or mutation.

From the repository root, copy the exact [published archive](https://rubygems.org/gems/aauth/versions/0.7.0) into the
Docker build context and supply its independently verified SHA-256:

```sh
(
  set -eu
  archive=/path/to/verified/aauth-0.7.0.gem
  AAUTH_ARCHIVE_SHA256=42725ddd2d3cd68f98174a47d544f2cb4328ff40b5996d5820eac463042e46f6
  : "${AAUTH_ARCHIVE_SHA256:?Set AAUTH_ARCHIVE_SHA256 to the verified archive SHA-256}"
  context="$(mktemp -d)"
  trap 'rm -rf -- "$context"' EXIT
  cp "$archive" "$context/aauth.gem"
  cp -R examples/ps_authorization_rails "$context/"
  docker build -t aauth-ps-auth-demo -f "$context/ps_authorization_rails/Dockerfile" \
    --build-arg RUBY_VERSION=3.4.13 \
    --build-arg AAUTH_EXPECTED_VERSION=0.7.0 \
    --build-arg AAUTH_ARCHIVE_SHA256="$AAUTH_ARCHIVE_SHA256" "$context"
  docker run --rm --network none aauth-ps-auth-demo
)
```

Repeat with `RUBY_VERSION=4.0.10`. Docker build fetches pinned Rails and Rack
packages and the Gem's normal dependencies. The demo installs the supplied
archive instead of the repository checkout. It aborts on the wrong hash or version.
Replace the archive argument and expected version only when intentionally
qualifying another candidate; this does not fetch an unpublished version.

One loopback TLS listener carries three distinct names, checked using an ephemeral
test-only CA and certificate, and forwards immutable request headers/body to Rails
or the fixture PS. Nothing is exposed on the host. Test consent is a scripted
local decision, not an authenticated browser or account workflow. The PS verifies
the Agent proof, presented Person Token and RT relationship separately. The same
Person Token cannot directly authorize the Resource.

- For GET the Resource issues 401, the PS holds the consent decision (202), and the
  Agent signs the PS poll with its Agent Token. After consent, it explicitly
  re-signs the original GET with its Auth Token.
- For a read-only JSON POST the Resource holds the original invocation (202).
  After PS authorization the Agent instead signs GET to the Resource Location.
  Rails processes only the stored verified bytes; the demo compares their SHA-256.
- A denied consent decision, another person's order, an unsupported operation,
  a revoked grant and an expired grant do not increment the protected read count.

Replay and pending state here is isolated in memory only. A deployment needs a
shared durable state adapter, application-owned consent/authenticated user
sessions, source-backed revocation, and an execution-and-result durability
boundary appropriate for its business effects. No hosted PS interoperability,
production consent or distributed storage is implied.
