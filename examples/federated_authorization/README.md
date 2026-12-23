# Federated Authorization Access over local HTTPS

The Agent asks an order API for a **read-only preview**, not a purchase. Follow
the trust boundary in the [integration design](../../docs/FEDERATED_AUTHORIZATION_DESIGN.md):

1. The Agent obtains a synthetic Person Token and presents it on a signed GET.
   The Resource asks for authorization, issuing a Resource Token addressed to
   the Access Server (AS).
2. The Agent signs a POST to the Person Server (PS) with its Agent Token. The
   PS validates the request, then signs its own POST to the AS with its PS key.
3. The AS returns an approval pending response. The PS gives the Agent a
   **different** PS-owned poll URL. After synthetic approval, the Agent signs
   a GET to the PS. The PS separately signs a GET to the AS.
4. The AS issues an Auth Token once; the PS verifies it before delivery, and
   the Agent verifies it before explicitly continuing with the original GET.
   The Resource checks the signed request and the application decides whether
   this verified `(PS, sub)` may preview this order.
5. A signed JSON POST verifies the exact UTF-8 body. A different order, a
   quantity outside the app's policy, a visitor whose AS request is denied, and
   revoked and expired grants do not reach the preview handler.

The script checks exactly one token issuance and two successful previews. It
does not execute orders or payments. The Agent, PS, AS and Resource have
separate roles; a synthetic Agent Provider issues the initial Agent Token.
Each listener uses a separate loopback port and role-specific TLS certificate
from one ephemeral fixture CA. The client verifies the certificate and
hostname and connects only to the known loopback role. During the run an
injected fixture transport reads only the exact known metadata URLs. This is
not a production ingress, an independent peer implementation, or an exercise
of default production DNS egress. Consent, issuance and replay stores are
throwaway in-process fixtures. The simulated clock advances test time without
changing your system time. Nothing listens on an external interface.

## Reproduce from RubyGems

From the repository root (use the matching revision of the examples):

```sh
for ruby_version in 3.4.13 4.0.10; do
  docker build --build-arg "RUBY_VERSION=$ruby_version" \
    --build-arg AAUTH_EXPECTED_VERSION=0.9.0 \
    -t "aauth-federation:$ruby_version" examples/federated_authorization
  docker run --rm --network none "aauth-federation:$ruby_version"
done
```

The program exits nonzero if it did not load the expected **installed** Gem.
Only Docker build needs package network access. The run needs no published
port, credentials, host Ruby or external network.

## Reproduce from a reviewed candidate before publication

Replace the path and digest with the reviewed artifact:

```sh
(
  set -eu
  context="$(mktemp -d)"
  trap 'rm -rf "$context"' EXIT
  cp examples/federated_authorization/Dockerfile examples/federated_authorization/check.rb examples/federated_authorization/local_tls.rb "$context/"
  cp /path/to/aauth-0.10.0.gem "$context/aauth.gem"
  expected_sha256="<verified SHA-256>"
  for ruby_version in 3.4.13 4.0.10; do
    docker build --build-arg "RUBY_VERSION=$ruby_version" \
      --build-arg AAUTH_INSTALL_SOURCE=archive --build-arg AAUTH_EXPECTED_VERSION=0.10.0 \
      --build-arg "AAUTH_ARCHIVE_SHA256=$expected_sha256" \
      -t "aauth-federation-candidate:$ruby_version" "$context"
    docker run --rm --network none "aauth-federation-candidate:$ruby_version"
  done
)
```


The v0.9.0 archive adds a second loopback HTTPS scenario with separately
opted-in Agent and Resource hold. The first result is received over TLS but
intentionally not handed to the Agent state machine. The replay is a newly signed
GET; the demo asserts one business JSON POST, one preview execution and
identical result bytes. It is not a live socket-loss or multi-process durability
test. No order mutation or payments are performed.

The v0.10.0 candidate extends the held TLS example to both GET and JSON POST. Each starts with approval pending and no invocation, then one invocation and a separate signed GET recovery. The POST is not resent.
