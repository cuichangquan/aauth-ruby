# Sign an AAuth request in Ruby

AAuth Ruby signs requests for the **resource-side Agent Identity Access**
profile. The application's Agent Provider supplies an Agent Token bound to
an Ed25519 public key. Load the corresponding **private** OpenSSL key from
your trusted secret store. The signer neither issues nor obtains tokens and
does not validate the provider's signature; the receiving API must verify
it with a configured trust policy.

```ruby
require "aauth"
require "json"
require "net/http"
require "openssl"

origin = "api.example" # Configuration, never an end-user URL or redirect.
signer = AAuth::Signer.new(
  authority: origin,
  private_key: agent_private_key, # OpenSSL::PKey object from trusted storage
  agent_token: external_agent_token
)

request = signer.sign_request(
  method: "POST",
  target: "/quotes?currency=JPY",
  body: JSON.generate(item: "tea", quantity: 3)
)
# For GET, omit body and use method: "GET".

http = Net::HTTP.new(origin, 443, nil) # Do not use environment-provided proxy.
http.use_ssl = true
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
http.verify_hostname = true
http.max_retries = 0
http.open_timeout = 5
http.read_timeout = 10
wire = Net::HTTPGenericRequest.new(
  request.method, !request.body.nil?, true, request.target,
  request.headers.merge("Host" => request.authority)
)
wire.body = request.body if request.body
response = http.start { |connection| connection.request(wire) }
# Do not follow a redirect or retry using this signed snapshot.
```

Keep a signer per configured HTTPS authority and credential. Use the exact
frozen snapshot; do not log, forward, modify or re-encode its headers, target,
or body. A custom transport must preserve them, verify TLS peer and hostname,
and disable automatic redirects and retries. Set a size limit and authorize
business operations on the server independently. The signer does not provide
business idempotency or guarantee whether a request acted after a lost response.

GET has no body. POST signs nonempty, uncompressed application/json of at
most 64 KiB. The caller generates and validates JSON; the signer hashes the
exact supplied bytes, without parsing or normalization. Only origin-form
ASCII targets, with valid percent escapes and no double leading slash, are
supported. A literal question mark, even with an empty query, is signed.
Resources requiring extra signature components or different credentials or
algorithms are outside this version's profile.

Rescue `AAuth::Signer::Error` for rejected input. Use its bounded `code`
symbol for diagnostics; never print the credential or fail open. Representative
codes include `:invalid_authority`, `:invalid_private_key`,
`:invalid_agent_token`, `:key_mismatch`, `:agent_token_expired`,
`:agent_token_not_yet_valid`, `:invalid_clock`, `:invalid_target`,
`:invalid_body`, `:payload_too_large`, `:unsupported_method` and
`:signing_failed`. Credential rotation requires a new signer. Presence of
a nonce does not prevent replay by itself; the receiver must enforce its
replay policy. The current GET profile is not deduplicated, and POST requires
a host-provided shared atomic store. See [POST integration](POST_INTEGRATION.md).

## Local HTTPS demo

From a current repository checkout, with Docker and Compose:

```sh
AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/signed_requests/compose.yml run --build --rm demo
```

The isolated demo installs the published Gem, then uses local test
credentials and a loopback TLS endpoint through a byte-transparent TCP relay.
It checks GET and POST success, unsigned challenge, and a signed GET denied
by application policy. Nothing is published, and no real issuer or service is
contacted at runtime. See the [demo details](../examples/signed_requests/README.md).
