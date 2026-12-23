# Ruby sender to Ruby API over HTTPS

From the repository root:

```sh
AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/signed_requests/compose.yml run --build --rm demo
AAUTH_INSTALL_SOURCE=rubygems RUBY_VERSION=4.0.10 docker compose -f examples/signed_requests/compose.yml run --build --rm demo
```

This installs the published aauth 0.10.0 Gem during the image build. Omit
`AAUTH_INSTALL_SOURCE=rubygems` to test a Gem built from the checkout. The running
container has no external network, no exposed host ports, and a read-only root
filesystem. It uses an ephemeral test TLS certificate and Agent Tokens. Nothing
contacts a real provider, publishes a Gem, creates an order, or makes a payment.

A Ruby client signs GET and POST using `AAuth::Signer`. The client verifies the
server certificate and hostname, and sends the signed request target and body
without rewriting, redirecting, or retrying. A byte-transparent TCP relay
forwards TLS to a Node.js HTTP/1.1 receiver, which passes the original request
target, guarded header values, and exact body bytes to the Ruby verifier. The
application uses only the verified identity and, for POST, the verified body.

Expected checks:

- Signed GET: HTTP 200. Repeated query parameters and percent encoding survive.
- Signed POST: HTTP 200. An explicit empty query and exact UTF-8 bytes survive.
- Unsigned GET: HTTP 401 with an Agent Token challenge.
- Signed GET from another agent: HTTP 403 by application policy, not authentication.

The synthetic issuer, ad hoc TLS trust, one-at-a-time ingress, in-memory replay
store, and local TCP relay are for this demo only. The relay is not evidence for
an HTTP-transforming proxy, HTTP/2, or a live issuer. Use a trusted HTTP ingress
and shared atomic replay store for real POST integration. See the
[POST integration guide](../../docs/POST_INTEGRATION.md).
