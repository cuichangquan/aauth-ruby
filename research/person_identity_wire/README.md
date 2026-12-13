# Person Identity Access: independent positive fixture

This **test-only**, deterministic fixture was generated offline with Go's
standard library (`crypto/ed25519`, `crypto/sha256` and JSON/Base64 encoders).
It does not import the Ruby SDK, contact any service, or implement a PS.
All keys are intentionally public test keys derived from named synthetic
seeds; all hosts are reserved `.example` names. Do not deploy these keys.

## Reproduce

From this directory with Go 1.26.4 (no dependencies or modules are needed):

```sh
GOTOOLCHAIN=local GOPROXY=off go run generate.go -check person_identity.json
GOTOOLCHAIN=local GOPROXY=off go run generate.go > /tmp/aauth-person-fixture.json
cmp /tmp/aauth-person-fixture.json person_identity.json
sha256sum person_identity.json
```

The generator verifies both JWT signatures and all three HTTP signatures
locally with Go Ed25519, and `-check` verifies that the committed bytes match
regeneration. This does not validate a Ruby implementation or establish
external SDK, TLS, PS/Resource discovery network or revocation interoperability.

## Use from an implementation test

- Freeze the verifier clock to `now`, which falls within each signature
  validity window and both token lifetimes. Use exact strings from the
  stored URL-to-document `discovery` map through an offline test adapter.
  The PS metadata declares both required endpoints; `/token` is metadata
  only and is not implemented or exercised.
- `agent_to_ps` is the Agent Token signed `POST /person`. Decode
  `body_base64` once to obtain the exact requested JSON bytes. The response
  fixture `person_response` is the offline modeled PS result, not evidence
  that issuance or consent ran. The Person Token lifetime obeys the
  one-hour ceiling and the enclosing Agent Token's expiration.
- `person_to_resource_get` presents that same PS-issued Person Token in
  `Signature-Key` and covers the original escaped query.
  `person_to_resource_post` uses the same credential, and covers
  `content-digest` and `content-type` as an additional Resource profile.
  The POST body includes UTF-8 and a trailing line feed; do not re-encode
  the JSON before validation. `signature_base` is a diagnostic witness,
  not verifier input. Reconstruct it from the wire fields.
- `person_required` represents the Resource challenge header; the
  HTTP-signature challenge/error details, policy, and complete HTTP
  exchange are outside this positive fixture set.
- A successful Person Token verification establishes only the opaque
  `expected_identity` issuer/subject at its configured audience; it
  does not establish approval, membership, scope, or an Agent Provider
  Agent ID at the Resource. The application must decide access separately.

Normative references: [AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
§§6.4, 7.1, 11.2, 11.3 and 11.5; [OpenID Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html);
[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) and [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530).

## Optional v0.5.0 baseline smoke test

With the published `aauth` 0.5.0 already installed, the Agent-to-PS way of
signing can be checked against its existing Agent Identity POST verifier.
This passed on Ruby 3.4.13 and 4.0.10 with a fixture-only replay stub;
it does not test PS issuance or Ruby Person Token support.

```sh
ruby -rjson -rbase64 -raauth - person_identity.json <<'RUBY'
abort "Expected aauth 0.5.0" unless AAuth::VERSION == "0.5.0"
f = JSON.parse(File.read(ARGV.fetch(0)))
store = Object.new
def store.claim(key:, expires_at:) = :accepted
verifier = AAuth::Verifier.new(
  trusted_issuers: ["https://ap.example"],
  clock: -> { f.fetch("now") },
  transport: ->(url) { JSON.generate(f.fetch("discovery").fetch(url)) },
  post: AAuth::PostProfile.new(replay_store: store, replay_namespace: "fixture-only")
)
req = f.fetch("requests").find { |r| r.fetch("name") == "agent_to_ps" }
result = verifier.verify_post_request(
  method: req.fetch("method"), authority: req.fetch("authority"),
  target: req.fetch("target"), headers: req.fetch("headers"),
  body: Base64.strict_decode64(req.fetch("body_base64"))
)
abort "Unexpected fixture outcome" unless result.success? &&
  result.agent_id == "aauth:fixture-agent@ap.example" &&
  result.verified_body == '{"resource":"https://resource.example"}'
puts "PASS: v0.5.0 Agent-to-PS fixture"
RUBY
```
