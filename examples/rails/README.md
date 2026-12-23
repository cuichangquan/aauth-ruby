# A signed tea quote in Rails

Run the GET, PostgreSQL POST and A2A examples together. From the repository
root with Docker Compose installed, run:

```sh
sh examples/rails/run.sh
```

The script stops on a failed check and removes its temporary PostgreSQL
project on exit. To run **only GET** without a database:

```sh
docker compose -f examples/rails/compose.yml run --build --rm demo
```

The repository Dockerfile installs `aauth 0.10.0` from RubyGems. If you run
the examples from the installed 0.10.0 Gem, its bundled Dockerfile defaults to
0.9.0. Use this command to run the same version as the repository:

```sh
root="$(ruby -e 'puts Gem::Specification.find_by_name("aauth", "= 0.10.0").full_gem_path')"
AAUTH_RAILS_VERSION=0.10.0 sh "$root/examples/rails/run.sh"
```

The build excludes the SDK source tree. Set `RUBY_VERSION=4.0.10` to use the other
CI version (default 3.4.13). The API uses Rails 8.1.4.1 (railties and
Action Pack), Rack 3.2.7 and Node 22.24.0. The GET demo needs no database,
account or host Ruby. The GET container has no external network.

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

## Optional POST with PostgreSQL

Use a separate Compose project for the POST example. From the repository root:

```sh
docker compose -f examples/rails/post.yml run --build --rm post
docker compose -f examples/rails/post.yml down -v
```

The second command disposes of the test database. The app and PostgreSQL 17
share an internal network with no published ports. PostgreSQL storage is
temporary. The example prints the actual server and pg driver versions.

[PostEndpoint](post_endpoint.rb) verifies a bounded, uncompressed JSON
request with `verify_post_request` before dispatch. Only the frozen
`verified_body` is passed to the controller. It checks the buyer policy,
UTF-8, duplicate JSON keys and the quote schema. The returned digest is
computed over the original verified bytes. There is no purchase.

[Run the checks](check_post.rb) to see two separate processes and database
connections race for one request. A single committed reservation allows
one Rails dispatch. A new connection still rejects the duplicate. A closed
connection yields 503 and no dispatch. The HTTPS cases also check a correct
quote (200), repeat submission (401), denied viewer (403) and invalid
quantity or duplicate JSON keys (400).

The [shared example store](../post_replay_store/postgres_store.rb) uses a
primary key, an atomic conditional insert and a dedicated autocommit
connection. The opaque key includes the configured namespace. It never
releases a reservation after denial or a lost response. Retain every row
through the SDK-supplied expiry, monitor clock alignment and only clean up
after that deadline. This demo discards all state at teardown. A real
service needs durable storage, bounded latency and its own idempotency policy
for newly signed requests. See the [POST integration guide](../../docs/POST_INTEGRATION.md).

## Signed A2A Task

Run the isolated A2A JSON-RPC example from the repository root.

```sh
docker compose -f examples/rails/post.yml run --build --rm a2a
docker compose -f examples/rails/post.yml down -v
```

[The client](check_a2a.rb) serializes each message once, signs the exact
POST to `/a2a` and sends it over local HTTPS. [The endpoint](task_endpoint.rb)
shares the POST verification and PostgreSQL replay policy. Only verified
body bytes and a locally mapped principal reach the A2A runtime.

1. An unsigned request receives HTTP 401 before A2A dispatch.
2. The buyer asks for tea. A signed `SendMessage` returns an input-required
   Task. Repeating the same signed request receives HTTP 401 before dispatch.
3. A different verified principal receives the JSON-RPC Task-not-found error
   when reading the buyer's Task.
4. The buyer signs a new message with the same Task ID and quantity 3.
   The Task completes with a 1,500 JPY quote. A signed `GetTask` returns
   the same Task, context, status and artifact.

The demo pins `a2a-rails 0.5.1`, `agent2agent 2.0.0` and the A2A 1.0
JSON-RPC binding. The ingress accepts only version 1.0 for this route.
The test process calls the version-specific Rails runtime directly with
the default engine routes disabled. Task state lives in one process.
PostgreSQL stores replay reservations only. This local integration adds
no Agent Card security scheme and makes no claim about external issuers,
streaming, payment authorization or other bindings.
