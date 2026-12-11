# Opt-in POST verification (v0.2.0 development)

The following API is on the development branch only, not in the published
`aauth` 0.1.1 Gem. It is for **resource-side Agent Identity Access**. Success
means the SDK verified the identity, signature, body integrity and replay
claim. It does not permit a business operation or promise exactly-once effects.

## Connect only to a trusted, bounded ingress

- Keep `verify_request` for GET. Enable POST explicitly with a `PostProfile`.
  Start with a shared, durable replay store whose `claim(key:, expires_at:)`
  atomically records an opaque key. It returns `:accepted` only after commit,
  `:duplicate` when already claimed, or `:unavailable`. The host must bound
  calls and preserve reservations through the absolute Unix deadline,
  across workers and restarts. No early eviction, fallback, automatic retry,
  or deleting a reservation when authorization or business work fails.
  Monitor verifier/store clock alignment and fail closed when durability or
  timing is uncertain. The [PostgreSQL probe](https://github.com/cuichangquan/aauth-ruby/tree/main/examples/post_replay_store)
  is disposable verification, not a production adapter.
- At the HTTPS server/proxy boundary, reject ambiguous framing, duplicate
  proof/body fields and trailers **before** header normalization/coalescing.
  Retain the effective method, authoritative configured host and exact
  origin-form target, including the raw query and a literal trailing `?`.
  Do not trust client-supplied forwarded headers, reconstruct the target from
  a decoded route or apply method overrides. Never enable this profile on
  an ingress without evidence it preserves these inputs.
- Capture binary message content after HTTP framing and before any decoder
  or app parser, enforcing the cap while reading (at most `limit + 1` bytes
  to identify oversize); do not rely on Content-Length alone. Reject
  compressed/encoded bodies or other media types. A Hash cannot reveal header
  duplicates already removed by the server. Do not pass Rails params,
  parsed/transformed JSON or reconstructed headers. With Rack, an audited
  adapter must establish these guarantees **before** reading `rack.input`;
  Rack/Rails alone does not provide raw target/header provenance.

## Pass only the verified snapshot to the application

The following is an application integration sketch. `trusted_ingress` and
`shared_store` are host-controlled, not SDK components.

```ruby
profile = AAuth::PostProfile.new(
  replay_store: shared_store,
  replay_namespace: "pricing-api-post-v1",
  max_body_bytes: 65_536
)
verifier = AAuth::Verifier.new(trusted_issuers: ["https://provider.example"], post: profile)
result = verifier.verify_post_request(
  method: trusted_ingress.method,
  authority: trusted_ingress.canonical_authority,
  target: trusted_ingress.raw_target,
  headers: trusted_ingress.validated_singleton_headers,
  body: trusted_ingress.bounded_binary_body
)
```

Use only the result returned by the verifier, not an application-created result.
If `result.success?` is false, do not process the body or return an identity.
Inspect only `error` and the relevant `response_headers`. An admitted unsigned
request gets a 401 Agent Token challenge; invalid signature or replay gets a
401 with the neutral signature error; body too large or media unsupported
maps to 413 or 415; store/key outage fails closed (e.g. 503).
`:post_disabled` means the endpoint should remain unavailable.

On success, apply host authorization to the verified identity and the same
verified method, authority and target that actually dispatch the request.
Use only `result.verified_body`: duplicate the frozen binary string only to
label it UTF-8, reject invalid UTF-8 and duplicate JSON members, and have
authorization, schema checks and execution use the **same** parsed object.
Never re-read the original stream or use framework-parsed params as a
fallback. Unsigned cookies/headers cannot change protected routing,
tenant, preconditions or idempotency decisions. An app-level denial is a 403
without signature negotiation headers. Do not log or serialize the result,
signature headers, token or body. A newly signed request can repeat the same
business intent; handle business idempotency separately.

## 日本語での導入時の注意

- **初期値はPOST無効**です。信頼済み発行者と、全プロセスが共有する原子的な
  予約ストアを設定した環境でだけ有効化してください。再送、結果不明、ストア障害時は
  処理しません。再送防止は業務の二重実行防止とは別です。
- Webサーバーやプロキシで、フレーミングの曖昧さや重複ヘッダーを拒否し、受信時の
  パス・クエリ原文と、変換前の本文バイト列をサイズ制限付きでSDKに渡します。
  Railsの `params` や、再生成したJSONを渡さないでください。
- 検証成功後は**返された `verified_body` だけを**UTF-8のJSONとして1回解析し、
  同じ解析結果でスキーマ・権限を確認してから処理します。署名されていない入力で
  処理先やテナントを変えず、結果オブジェクトやトークン・本文はログに残しません。
