# Isolated HTTPS ingress evidence

This disposable check uses HAProxy TCP passthrough and a Node.js HTTPS origin
(HTTP/1.1 only), then feeds the declared canonical authority, raw request target,
individual protected headers and de-framed bytes to the AAuth Ruby opt-in API.
It checks signed UTF-8 content and a repeated raw query (with preserved percent
escape casing), explicit empty versus absent queries, rejection of five duplicate
singleton headers before normalization, a bounded-body 413, and replay denial.
The TLS client verifies the disposable certificate and hostname.

Run from this repository root, with no host ports exposed:

```sh
docker compose -p aauth-post-ingress -f examples/post_ingress/compose.yml up -d --build --wait
docker compose -p aauth-post-ingress -f examples/post_ingress/compose.yml exec -T origin ruby examples/post_ingress/check.rb
docker compose -p aauth-post-ingress -f examples/post_ingress/compose.yml down --rmi local --volumes
```

Repeat the first command with `RUBY_VERSION=4.0.10` to check the other Ruby series.
Observed versions: HAProxy 3.0.11 and Node.js v22.24.0 on Linux ARM64.

The proxy deliberately operates at layer 4; this does not demonstrate HTTP
rewriting proxies, ingress configurations that discard duplicates or original
framing, HTTP/2, chunked bodies, trailers, or production issuer discovery.
The single-threaded bridge uses synthetic keys, a fixed clock and an in-memory
store only for the fixture. Neither is a deployment recipe. See the separate
PostgreSQL probe for controlled multi-process store evidence.
