# Rails Resource-Managed Access demo

A synthetic Ruby Agent requests read access to tea order `tea-001`. Rails
authenticates the reviewer separately from the Agent, consumes the interaction
code, and accepts a CSRF-protected decision. An Agent-signed same-origin GET
poll returns one terminal result; another poll gets 410. Rails serves the
allowed order, replaces its session token, refuses a different order, and
demonstrates explicit no-interaction policy and user denial. The original
request is never automatically resent by the SDK.

From the root of a repository checkout with Ruby and Docker available,
stage the candidate in a temporary build context:

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cp -R examples/resource_managed_rails "$work/"
  mkdir "$work/signed_requests"
  cp examples/signed_requests/run.rb "$work/signed_requests/"
  gem build --strict aauth.gemspec --output "$work/aauth.gem"
  SHA=$(openssl dgst -sha256 -r "$work/aauth.gem" | cut -d ' ' -f 1)
  docker build --file "$work/resource_managed_rails/Dockerfile" \
    --build-arg AAUTH_ARCHIVE_SHA256="$SHA" -t aauth-rma-demo "$work"
  docker run --rm --network none --read-only --tmpfs /tmp:mode=1777 aauth-rma-demo
)
```

For Ruby 4.0 use `--build-arg RUBY_VERSION=4.0.10`; default is 3.4.13. If
you have an approved candidate, copy that archive as `$work/aauth.gem`
instead of rebuilding, and supply its independently recorded SHA-256. To
build from extracted Gem examples rather than a checkout, copy the two
example folders from that archive. Docker fetches build-time dependencies;
the runtime is offline. The checksum pins the candidate archive, not a
fully locked Rails dependency tree.

`check.rb` automates the browser-equivalent TLS requests to show all flows
without launching a browser or exposing a port. The ephemeral Agent Provider,
browser account, and HTTPS certificate run only in the demo. Node validates
incoming HTTP/1.1 singleton fields before the Rails application sees them;
the client verifies the test certificate and hostname without redirects or
request retry. The Rails policy uses uniquely scoped opaque session references
and stores only session/code digests; the demo's browser password is generated
for each isolated run. The enrollment, poll-consumption and approval
transition store is bounded and protected by a single process mutex, not
production multiworker state. Production needs authenticated user identity,
a transaction-backed state/rate-limit store, revocation, TLS ingress review,
secret filtering, and app-level policy/idempotency. No payments, real orders,
JSON POST business operation, live issuer verification, or implementation
listing is implied by this demo.

## 日本語

合成した注文データを、ブラウザ承認・署名付きポーリング・鍵に紐付いた
セッションで取得する例です。許可外の別注文とユーザー拒否も確認します。
上のコマンドは候補GemをSHA-256で照合してからインストールし、外部ネットワーク
なしで結果を表示します。ブラウザ操作を模擬するローカルHTTPSの実演であり、
本番用認証、共有ストア、外部発行者、実注文、決済は対象外です。
