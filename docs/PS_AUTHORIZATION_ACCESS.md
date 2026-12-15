# Three-party PS Authorization Access

Introduced in [v0.7.0](https://rubygems.org/gems/aauth/versions/0.7.0). The core remains
framework-independent. This is a bounded draft-00 Ed25519 HTTPS GET/JSON POST
profile. Read the [design and verification plan](PS_AUTHORIZATION_DESIGN.md)
and run the [controlled Rails example](../examples/ps_authorization_rails/README.md).

## Resource / API 提供側

Configure your canonical Resource identifier and HTTPS origin, exact trusted
Person Server, Ed25519 Resource signing key, scope registry and Host revocation
adapter. Publish the same `scope_descriptions` and Resource public JWKS under
Resource metadata. Configure an atomic POST replay adapter when enabling POST.
The application obtains method, authority, target and singleton headers from
trusted TLS ingress. It must not accept an unauthenticated forwarded host,
reconstruct JSON for signing, or read the unverified body for protected policy.

```ruby
require "aauth"

mode = AAuth::PSAuthorization::Resource
resource = mode.new(
  resource_id: "https://shop.example",
  request_origin: "https://shop.example",
  person_server: "https://people.example",
  key_id: "shop-signing-1", signing_key: shop_private_key,
  scope_descriptions: {"orders:read" => "Read your own orders"},
  revocation: trusted_status_adapter, post: shared_post_profile,
  pending_store: durable_pending_store
)

policy = lambda do |verified|
  account = account_for(verified.issuer, verified.subject)
  if account.nil? || !read_own_order?(account, verified)
    mode::Decision.deny
  elsif verified.credential_kind == :auth && verified.scopes.include?("orders:read")
    mode::Decision.allow(required_scopes: ["orders:read"])
  else
    mode::Decision.challenge(required_scopes: ["orders:read"])
  end
end

result = resource.admit_request(**trusted_request_snapshot, policy:)
if result.authorized?
  read_order_from_verified_request(result.evidence)
else
  respond(result.status, result.response_headers, result.body)
end
```

Map scopes against registered operations by exact value and compare the
verified directed identity with the local account/data owner. A Person Token
can justify a challenge, not access. A successful JWT alone is not permission,
human consent or payment authority. Make the policy callback read-only and
safe to repeat. Invoke only on the authorized result. The SDK checks
`Observation.new(status, observed_at, valid_until)` supplied by trusted
revocation logic; a cache fetch time is not an issuer observation. Stale,
unknown and unavailable observations cannot grant access. The host must enforce
authoritative source, observation order, and immediate pre-dispatch policy where
its business risk requires it.

To hold an invocation, return `Decision.hold(required_scopes: ...)` on a
configured route and mount `poll_pending` on the dedicated same-origin GET path.
Pass both the current local read policy and the invocation callback. The
callback receives the verified original method/target/body. Return a
`PendingReceipt` bounded to 16 KiB; 429 and 410 are reserved for polling,
and a locationless application 202 is terminal. The test-only
`MemoryPendingStore` serializes threads in one process; it is neither durable
nor multiprocess-safe. A production adapter must atomically persist a single
claim per invocation, record its completing issuer/jti, bound expiry and result
size, and preserve a recoverable result through the Auth Token expiry. An
indeterminate outcome is not permission to re-execute a business operation.
A later poll can be denied disclosure after execution; that response does not
prove the operation never ran.

## Agent / 送信側

Preferred bridge: obtain an opaque Person Identity credential through the
existing `AAuth::PersonIdentity::Agent`, then reuse its trust and fetch budget
with `AAuth::PSAuthorization::Agent.from_person_identity(agent:, resource_id:)`.
Call `person_credential(opaque_credential)` to import it, then
`prepare(credential:, method:, target:, body:)` to get an immutable request
attempt. Ordinary transport must verify HTTPS and effective origin, never follow
redirects, and associate each response with the actual sent request. On a
supported challenge pass that attempt, its `Agent::Response` and host-approved
`allowed_scopes` to `begin_authorization`.

Send the exchange's signed request to the PS. Feed responses with
`exchange.receive(response:)` and when due send `exchange.poll_request`.
Keep PS interaction with the authenticated user separate; do not log tokens,
request signing headers, pending handles, claim bodies or codes.

- For a verified initial 401, `delivery.next_attempt` represents an explicit
  caller decision to re-send the original operation with fresh signature and
  authorized credential. Never retry a business POST merely because a transport
  timeout or unbound 401 occurred.
- For Resource 202, `delivery.next_attempt` is always a signed **GET** to the
  original Resource pending endpoint. On lost poll responses use the delivery's
  read-only recovery path after the interval; it must never submit the original
  POST. A narrowing grant never authorizes an ungranted operation.
- PS 202 is a separate flow signed with the original Agent Token. Automatic
  long-lived exchange renewal is not implemented: expiry or an unknown outcome
  ends automatic handling, not permission to resubmit. Scope alone never
  replaces application account ownership or approval.

既存のPerson Identityの資格情報をそのまま橋渡しでき、生トークンをアプリに渡す必要はありません。
最初の401に対する再要求だけが、呼び出し側の明示判断のもとで元のPOSTを送る経路です。
Resourceの202待ち、応答喪失、PSの対話待ちから元のPOSTを自動再送しません。
キャッシュから失効確認を取り直しても元の観測を新しく扱わず、確認不能なら保護処理を許可しません。

Scope in the example is application-defined. This release does not provide a
production Person Server, a signed revocation endpoint, mission or tenant
claims, an AS, R3, payment operations, blanket AAuth conformance, or evidence
against a hosted PS. The Go fixtures and local PS are synthetic.

### Private pending store contract

Use `PendingInvocation#to_storage` / `PendingInvocation.from_storage` and
`Resource::PendingReceipt#to_storage` / `.from_storage` for explicit trusted
database I/O. The row can contain an application body and pseudonymous identity:
protect it as private data, never log it, and never treat unsigned network data as
a storage row. These codecs validate structure, not storage authenticity.
A host adapter must provide the following atomic operations:

| Method | Required behavior |
| --- | --- |
| `create(handle:, invocation:, now:)` | Insert immutable snapshot once, no replacement; `:created` only on committed insert. |
| `read(handle:, now:)` | Return a decoded, immutable invocation or nil. Unclaimed rows expire at the invocation deadline; claimed rows, including completed results, stay readable through the completing Auth Token exp even if the original invocation deadline passed. |
| `claim(handle:, invocation_id:, completion_key:, retain_until:, now:)` | Compare exact stored handle/snapshot, bind one issuer/jti to the invocation and return `:claimed` once before execution. Same claimant gets `:pending`, the stored receipt or `:outcome_unknown`; another claimant gets `:gone`. |
| `complete(handle:, invocation_id:, completion_key:, receipt:, now:)` | Only the existing claimant may store one bounded receipt or the `:outcome_unknown` marker; return `:stored` only after commit. Never clear or reuse an uncertain claim. |

An application needing multipart transactions must arrange that business effects
and result recovery agree in its own database/operation layer. The codec has a
fresh-process round-trip test; no production DB adapter is shipped or verified.
