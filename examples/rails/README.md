# A signed tea quote in Rails

From the repository root, run this with Docker Compose.

```sh
docker compose -f examples/rails/compose.yml run --build --rm demo
```

The build installs `aauth 0.3.1` from RubyGems. Only the examples enter
the image. Set `RUBY_VERSION=4.0.10` before the command to run the other
CI version (default 3.4.13). The API uses Rails 8.1.4.1 (railties and
Action Pack), Rack 3.2.7 and Node 22.24.0. No database, account or
host Ruby is needed. The disposable container has no external network.

| HTTPS request | Expected response |
| --- | --- |
| Signed GET to /prices/tea, with no query or a trailing question mark | 200, 500 JPY for one bag, original target preserved |
| Buyer requests three bags with repeated, escaped tags | 200, 1,500 JPY |
| Verified viewer without permission | 403 from Rails |
| Unsigned request or wrong fixture provider key | 401 before Rails |
| POST to the GET-only example | 405 before Rails |

The build also checks duplicate fields before normalization. A separate
endpoint check simulates an unavailable discovery service and expects 503.

## Follow a request

1. [The client](check_get.rb) uses fresh synthetic credentials with
   `AAuth::Signer`. The HTTP client verifies the ephemeral certificate and
   hostname. Both ends of the TCP relay and the HTTPS listener use loopback.
2. [The HTTP/1.1 ingress](../signed_requests/ingress.cjs) reads the original
   target and raw header occurrences before combining values. It enforces
   the fixed host, path, method, field count and byte bounds. Each complete
   frame travels over an inherited Unix socket pair to [one worker](fixture.rb).
   There is no publicly addressable Rails listener.
3. [The endpoint](endpoint.rb) passes the original target and fields to a
   long-lived verifier. Only a successful result can create a fresh Rack
   environment for the fixed route. Temporary key unavailability yields 503.
4. [Rails](application.rb) authorizes the issuer and agent together before
   quoting a price. Only then does the action read quantity from the verified
   target. No purchase or payment is made.

A generic Rack environment cannot establish whether duplicate header fields
were already combined. This example checks one controlled ingress, one
request at a time, with in-memory issuer discovery. Other HTTP servers,
proxies, HTTP/2 and real issuers need independent verification.
