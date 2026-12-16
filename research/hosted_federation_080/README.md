# Hosted four-party interoperability: published aauth 0.8.0

December 16, 2026 JST. macOS ARM64 Docker Desktop, disposable official Ruby
3.4.13-bookworm and 4.0.10-bookworm containers, no host mounts or package
installation. Both used the unmodified public Gem and its standard HTTPS key
discovery with no redirects or substituted keys. The archive SHA-256 matched
`2c84c3d8b9a55d3e012fd7f950e25acb85cb6338621b11d68a87ba627b972d79`.

[Operator directory](https://gitlab.com/sidecat-dev/aauth-hosted/-/raw/main/web/servers.html#L42):
public AP `ap`, Go Person Server `go-fps`, Access Server `go-as` and Resource
`go-records/records`. The [operator pins](https://gitlab.com/sidecat-dev/aauth-hosted/-/raw/main/README.md#L19)
name Go `ad34a9a` and reference deployment
`db48927a3ec7e074e89c9c7851e415ca8c0eb887`; no runtime build attestation was
available. Go's [editor snapshots](https://gitlab.com/sidecat-dev/aauth-go/-/raw/ad34a9a/SPECIFICATIONS.md#L9)
predate the WG drafts. The result is interoperability of the common wire
profile, not full draft-00 conformance.

| Observed stage | 3.4.13 | 4.0.10 |
| --- | --- | --- |
| Metadata and Ed25519 JWKS, four roles | 200 each | 200 each |
| Disposable synthetic AP enrollment and refresh | 201 / 200 | 201 / 200 |
| Signed Person Token request to Go PS | 200 | 200 |
| First signed Resource GET | 401 | 401 |
| SDK verifies Resource Token for configured AS and presented Person Token | PASS | PASS |
| PS returns immediate grant; SDK verifies AS issuer, Resource, PS/person, Agent key, read scope and bounded expiry | 200 | 200 |
| One authorized GET, expected synthetic subject | 200 | 200 |

The Agent did not contact the AS token endpoint; PS→AS internal HTTP was not
observed. Hosted pending consent and Resource-held delivery were not run (the
published Go fixture chooses immediate consent and v0.8.0 lacks Resource-hold
support). This was separate from the earlier hosted v0.7 three-party read and
local Go crossover. No external business POST, negative tests, real data,
payments, or public run submission.

## Optional reproduction

The operator documents disposable synthetic [AP bootstrap](https://aauth.sidecat.dev/quickstart.html)
and separately lists the four-party hosts. Confirm scope and permission are
still current before running; do not run as CI or against production. The fixed
driver refuses unexpected routes, retains credentials only in process memory and
reports statuses, not credentials or response bodies.

```sh
for version in 3.4.13 4.0.10; do
  docker run --rm --pull=never --cap-drop=ALL --security-opt=no-new-privileges -i \
    "ruby:$version-bookworm" sh -ec '
    unset HTTPS_PROXY HTTP_PROXY ALL_PROXY https_proxy http_proxy all_proxy RUBYOPT RUBYLIB SSLKEYLOGFILE
    cd /tmp
    gem fetch aauth -v 0.8.0 --clear-sources --source https://rubygems.org
    echo "2c84c3d8b9a55d3e012fd7f950e25acb85cb6338621b11d68a87ba627b972d79  aauth-0.8.0.gem" | sha256sum -c -
    gem install --no-document --clear-sources --source https://rubygems.org ./aauth-0.8.0.gem
    ruby - --public-sandbox
  ' < sidecat-federated.rb || exit
done
```
