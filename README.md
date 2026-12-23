# AAuth Ruby

[日本語](README.ja.md) · [Changelog](CHANGELOG.md) · [Roadmap](https://github.com/cuichangquan/aauth-ruby/blob/main/ROADMAP.md)

An independent Ruby SDK for receiving signed agent requests under
[Agent Auth (AAuth)](https://openid.net/wg/aauth/). It verifies the agent's identity.
**Your application decides what that identity may do.**

**Release status:** [v0.9.0](https://rubygems.org/gems/aauth/versions/0.9.0) is published on RubyGems and its package bytes match the verified build. v0.10.0 is unreleased.
The packaged README reflects the publication state at build time; consult the
[release list](https://github.com/cuichangquan/aauth-ruby/releases) for current status.

## Federated Authorization Access

Add an explicitly trusted Access Server between the Person Server and the
Resource policy. See the [integration guide](docs/FEDERATED_AUTHORIZATION_ACCESS.md)
and [four-role Docker example](examples/federated_authorization/README.md).
The existing three-party API is unchanged. Our
[hosted v0.7.0 check](research/hosted_ps_070/README.md) is a separate,
read-only three-party result. [Hosted v0.8.0 federation](https://github.com/cuichangquan/aauth-ruby/tree/main/research/hosted_federation_080)
covered immediate issuance for a synthetic read, not approval pending or
Resource hold. On v0.9.0, [opt-in Resource-held delivery](docs/FEDERATED_AUTHORIZATION_ACCESS.md#deferred-resource-delivery-v090)
retrieves a result with a signed GET instead of resending the initial POST.

## PS Authorization Access

Use a trusted Person Server grant for opt-in signed HTTPS GET and JSON POST.
The SDK verifies the grant and exact request proof; the application must still
check scopes, account/ownership and the operation. See the
[integration guide](docs/PS_AUTHORIZATION_ACCESS.md) and
[controlled Rails Docker demo](examples/ps_authorization_rails/README.md).

## Person Identity Access

Verify which person a trusted Person Server identifies to your API, then apply
your own account and authorization policy. Use the [integration guide](docs/PERSON_IDENTITY_ACCESS.md)
or the [Docker Rails member demo](examples/person_identity_rails/README.md).
This is a new opt-in API, independent of Resource-Managed sessions.

## Resource-Managed Access

The Resource can check its own policy or ask an authenticated user to approve a
specific operation. The Agent uses the opaque session on later signed requests;
the session alone is never a bearer credential. Try the [Rails HTTPS order
demo](examples/resource_managed_rails/README.md) or read the [integration guide](docs/RESOURCE_MANAGED_ACCESS.md).
See the [scope and threat model](docs/V0_5_0_RESOURCE_MANAGED_ACCESS.md) and
[independent Go interop](research/resource_managed_wire/README.md).

## Try it with Docker

From the repository root, with Docker and Compose available, try the
[published RubyGems package](https://rubygems.org/gems/aauth/versions/0.9.0):

```sh
AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/price_lookup/compose.yml run --build --rm demo
```

The build installs the published Gem without compiling or loading a checkout of the SDK. The container then runs five GET checks with
fresh test keys and in-memory issuer discovery, plus four fixed Python/Go POST fixtures. The [example code](examples/price_lookup/demo.rb)
models HTTP response statuses in process rather than starting a web server. It needs no host Ruby, does not
listen on a port, and has no runtime network access. **No order or payment is made.**

| Tea price lookup | Expected result |
| --- | --- |
| Allowed agent signs for three bags | 200, ¥1,500 |
| Quantity changes to four without a new signature | 401, invalid signature |
| Allowed agent signs for four bags | 200, ¥2,000 |
| Valid signature from an agent denied by application policy | 403 |
| Initial request without credentials | 401, `AAuth-Requirement: requirement=agent-token` |

The command exits nonzero on an unexpected result. Contributors can omit
`AAUTH_INSTALL_SOURCE=rubygems` to build and test the candidate from the current checkout instead.
See the [release notes](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.9.0) for package verification.

## Try a Rails API

[Run the Rails quote example](https://github.com/cuichangquan/aauth-ruby/tree/main/examples/rails)
with Docker Compose. A signed GET reaches a Rails controller through local
HTTPS. The controller checks the verified identity before returning a price.
A separate POST example uses PostgreSQL to admit one signed quote across
two workers. [Continue a signed A2A Task](https://github.com/cuichangquan/aauth-ruby/tree/main/examples/rails#signed-a2a-task)
to see how verified identities map to Task owners. The Gem keeps its existing dependencies.
Run all three checks from the repository root with Docker Compose.

```sh
sh examples/rails/run.sh
```

If you have installed `aauth 0.9.0`, you can run the [three examples](examples/rails/README.md)
without a checkout. Set the version explicitly because the Dockerfile inside
that Gem defaults to the previous public release (0.8.0).

```sh
root="$(ruby -e 'puts Gem::Specification.find_by_name("aauth", "= 0.9.0").full_gem_path')"
AAUTH_RAILS_VERSION=0.9.0 sh "$root/examples/rails/run.sh"
```

## Sign requests

Since v0.3.0, the Gem has included
`AAuth::Signer` for Ed25519 GET and JSON POST using an external Agent Token.
It returns the exact bytes and headers for your HTTP client; it does not
issue tokens, send requests, or grant application permissions.
See the [signing guide](docs/SIGNING.md) and [local HTTPS Docker demo](examples/signed_requests/README.md).

## Add verification to a Ruby API

Requires MRI Ruby 3.4 or 4.0, RubyGems 3.5.3 or later, and an OpenSSL build with Ed25519 support. To use the published version, add
`gem "aauth", "= 0.9.0"` to your Gemfile and run `bundle install`.
Reuse a long-lived verifier for each trust configuration. Cache state and the
refresh limit are not shared across processes or verifier instances.

```ruby
require "aauth"

verifier = AAuth::Verifier.new(trusted_issuers: ["https://provider.example"])
result = verifier.verify_request(
  method: "GET",
  authority: "shop.example",
  target: "/prices/tea?quantity=3",
  headers: received_headers, # Hash of received HTTP header names to strings
  body: nil
)

if result.success?
  # Apply your own authorization policy, including who may read this resource.
  allowed = policy.allow_price_lookup?(result.issuer, result.agent_id)
  allowed ? 200 : 403 # Return the price only when allowed.
else
  # Example response mapping. Do not treat a failed verification as authorized.
  [result.error, result.response_headers]
end
```

Only trust issuers authorized to assert agent identities for your application.
Use a configured, canonical authority for the resource, not an arbitrary forwarded
host. Pass the original request target: do not decode paths, reorder query
parameters, merge repeated parameters, or change percent encoding before
verification. Supply the HTTP signature fields without rewriting their values.
A successful result contains the verified issuer and agent ID. On failure,
the result contains an error and any applicable protocol response headers, but
no identity. If trusted issuer discovery is temporarily unavailable, deny the
operation and handle the service failure separately from invalid credentials.
The app owns HTTP status mapping and authorization. For example:

| Result | Application response |
| --- | --- |
| `:challenge` or `:invalid_signature` | 401; include the result's applicable response headers |
| `:unsupported_request` | Reject the unsupported request; no identity is available |
| `:key_unavailable` | Do not authorize; for example, return 503 for a temporary discovery outage |
| Verified identity denied by policy | 403 without signature-error or negotiation headers |

## Opt-in POST

v0.2.0 adds opt-in resource-side POST for bounded, unencoded JSON. It verifies the
signed `Content-Digest` and `Content-Type`, requires a host-provided shared
atomic replay store, and returns the exact verified body only after all checks.
GET remains supported with the same API. This does not authorize app actions.

See the [POST integration guide](docs/POST_INTEGRATION.md) for configuration and
trusted-ingress requirements. Omit `AAUTH_INSTALL_SOURCE=rubygems` from the
Docker command to test the locally built candidate with GET and the independent
Python/Go POST fixtures. That mode does not publish or use a live issuer.

## Published profile and limits

- API-side **Agent Identity Access** from [AAuth Protocol 1.0 draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html) and [OpenID Signature Keys 1.0 draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html): bodyless GET and opt-in JSON POST, Ed25519 only, and an explicit list of trusted HTTPS issuers. This draft profile is not a claim of full AAuth conformance.
- For GET, supported HTTP signature components are `@method`, `@authority`, `@path`, `@query`, and `signature-key`, without component parameters. Query coverage is required when the request target includes a query.
- If present, an HTTP signature `keyid` must match the verified confirmation JWK’s `kid`. The HTTP signature `alg` hint does not choose the algorithm.
- The default discovery transport validates HTTPS endpoints, pins the checked public IP while verifying the TLS hostname, and follows no redirects. A custom `transport:` replaces that guard; only provide trusted code with equivalent safeguards for real requests. JWKS retrieval is limited to at most once per issuer per minute per verifier. Cache directives that prevent reuse or expire sooner can make a subsequent call temporarily unavailable.
- The HTTP signature freshness window and the Agent Token's expiry are separate checks. GET requests are not deduplicated inside the freshness window. POST uses the configured atomic replay store. The optional `revoked:` callable can reject locally known revoked tokens by issuer and token ID, but there is no built-in revocation feed. Key changes are observed through bounded issuer-key caching.
- This **Agent Identity price lookup** does not request or verify Person Identity or PS Authorization; use their separate guides. It does not authorize orders or payments. ES256 and generalized delegation are outside the SDK profile.
- Do not record raw signature headers or tokens in application or proxy logs. The demo uses injected discovery rather than claiming live issuer interoperability.

[Phase 1 research](https://github.com/cuichangquan/aauth-ruby/tree/main/research/phase1) describes the independently generated Python
fixtures. The generators target an earlier draft; those fixtures cover the
overlap, not complete compatibility with the current draft.

## External interoperability

The [v0.4.0 verification record](https://github.com/cuichangquan/aauth-ruby/blob/main/research/external_040/README.md) documents live Sidecat token
issuance, signed GETs to hosted Rust and Go resources, and separate GET/POST
checks against local Ruby, Python, and Go. It includes reproduction steps and
limits; it is not a full conformance or production-readiness claim.
