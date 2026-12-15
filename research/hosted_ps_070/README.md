# Hosted three-party PS interop: public aauth 0.7.0

2026-12-15 (UTC), Docker Desktop on macOS (ARM64), disposable official Ruby 3.4.13-bookworm and 4.0.10-bookworm containers, no host mounts, no host package installs. Direct HTTPS with standard SDK discovery, no proxy override, redirects, key snapshots, or key substitution. Both public downloads matched SHA-256 `42725ddd2d3cd68f98174a47d544f2cb4328ff40b5996d5820eac463042e46f6`.

[OpenID WG implementation directory](https://github.com/openid/aauth/blob/main/resources.md#implementations) → [Sidecat public synthetic quickstart](https://aauth.sidecat.dev/quickstart.html); [deployment pins](https://gitlab.com/sidecat-dev/aauth-hosted/-/raw/main/README.md#pins) identify its direct PS as Rust alpha.29, b60eac37fe686b7069e0d464254acf7564c071c5, from reference deployment db48927a3ec7e074e89c9c7851e415ca8c0eb887. The dependency’s editor snapshots differ from published WG draft 00; this is bounded wire interoperability, not a claim of full draft conformance. The public read permission excludes other scopes and needs no human account, mission or interaction. [Operator’s detailed protocol](https://gitlab.com/sidecat-dev/aauth-hosted/-/raw/main/web/llms.txt) clarifies that the nominal 180-second Auth Token maximum is clamped to the parent tokens. This agrees with [draft 00 §9.4.1](https://openid.net/specs/aauth-protocol-1_0-00.html#section-9.4.1).

| Observation | Ruby 3.4.13 | Ruby 4.0.10 |
| --- | --- | --- |
| AP/PS/Resource public metadata and JWKS, exact issuers + Ed25519 | 200 each | 200 each |
| Synthetic disposable keys: enroll / refresh | 201 / 200 | 201 / 200 |
| Signed Person Token request | 200 | 200 |
| Signed Resource request using Person Token | 401 bound challenge | 401 bound challenge |
| Signed Auth Token request to hosted PS | 200 | 200 |
| One final protected GET, exact synthetic subject and checked scope / expiry | 200 | 200 |

No real data, real payment, production accounts, callback, public conformance submission, failure-case traffic, or external resource write. The sandbox creates exactly one in-memory synthetic AP enrollment per run, as documented. Keys and tokens stay in process memory; output only yields status/results. Immediate issuance and protected read only: a Ruby Resource against hosted PS, browser interaction, deferred approval, Resource polling, JSON business POST, federation, production and full draft conformance are not established. Cloud direct DNS not available for the three fixture origins; no proxy-based authenticated flow was run.

## Reproduce

First confirm the operator still documents this synthetic path and that your network and organization permit it. Do not run in CI by default. From this evidence directory, using pre-existing image tags, run:

```sh
for version in 3.4.13 4.0.10; do
  docker run --rm --pull=never --cap-drop=ALL --security-opt=no-new-privileges -i \
    "ruby:$version-bookworm" sh -ec '
    unset HTTPS_PROXY HTTP_PROXY ALL_PROXY https_proxy http_proxy all_proxy RUBYOPT RUBYLIB SSLKEYLOGFILE AAUTH_SIDECAT_PROXY
    cd /tmp
    gem fetch aauth -v 0.7.0 --clear-sources --source https://rubygems.org
    echo "42725ddd2d3cd68f98174a47d544f2cb4328ff40b5996d5820eac463042e46f6  aauth-0.7.0.gem" | sha256sum -c -
    gem install --no-document --clear-sources --source https://rubygems.org aauth-0.7.0.gem
    ruby - --public-sandbox' < sidecat-direct.rb || break
done
```

The historical probe used default discovery for both PASS results. Its dormant diagnostics transport was never used and can be omitted before publishing the helper, provided the documented standard execution is retained.
