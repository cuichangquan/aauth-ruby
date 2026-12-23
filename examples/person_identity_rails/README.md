# Rails Person Identity Access demo

A synthetic Agent accesses a read-only tea club benefit. An HTTPS request
without a credential receives `AAuth-Requirement: requirement=person-token`.
The Agent obtains a Person Token from a **local fixture** Person Server (PS),
then presents it in signed GET and JSON POST requests. Rails authenticates the
directed identity, looks it up under its issuing PS, and separately decides
whether that person is a member. A second, authenticated identity is denied
without a signature challenge. No purchase, payment, write, or real person data.

## Run a verified Gem in Docker

Use the final verified candidate before publishing, or download the published
Gem after release. Use its independently recorded SHA-256, and set both the archive path and
`AAUTH_EXPECTED_VERSION` to the same selected version. The commands show the
public 0.10.0 version; for a different reviewed version, set both to that version.
The build context contains only the demo and that exact Gem, not SDK source.

```sh
(
  set -eu
  archive=/path/to/aauth-0.10.0.gem
  hash=REPLACE_WITH_VERIFIED_SHA256
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cp -R examples/person_identity_rails "$work/"
  cp "$archive" "$work/aauth.gem"
  for ruby in 3.4.13 4.0.10; do
    docker build -f "$work/person_identity_rails/Dockerfile" --build-arg RUBY_VERSION="$ruby" \
      --build-arg AAUTH_EXPECTED_VERSION=0.10.0 --build-arg AAUTH_ARCHIVE_SHA256="$hash" -t "aauth-person-demo:$ruby" "$work"
    docker run --rm --network none --read-only --tmpfs /tmp:mode=1777 "aauth-person-demo:$ruby"
  done
)
```

Docker fetches Rails and Gem dependencies at build time. The run uses
loopback TLS 1.2+ with SNI, hostname and certificate validation. The gateway
preserves target/body bytes, checks raw singleton headers, and does not pass
credentials to regular Rails headers or logs. Explicit local transport maps
three synthetic names to loopback and does not follow redirects. The fixture
PS uses an independently generated OpenSSL signing key and a synthetic roster;
it does not implement production enrollment, browser approval, revocation
delivery, a shared store, or an Auth Token endpoint. The SDK's deferred
acquisition path is tested separately. This demo does not constitute hosted
PS compatibility or a production TLS/reverse-proxy configuration.

## 日本語

会員向けのお茶試飲特典を、Person Tokenを使って閲覧するローカル実演です。
署名と人物識別子の検証が成功しても、会員でなければRailsは403を返します。
実際の注文・決済・個人情報・外部PSは使いません。SDK本体をチェックアウト
せず、ハッシュ確認済みGemからRuby 3.4・4.0それぞれのDockerで検証できます。
