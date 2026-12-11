# v0.2.0 candidate quality evidence

Release scope: resource-side Agent Identity Access; existing bodyless GET
unchanged; POST is opt-in, nonempty JSON with no content coding, signed
SHA-256 Content-Digest and Content-Type, Ed25519, and a host-supplied atomic
replay store. [POST guide](POST_INTEGRATION.md) · [design](V0_2_0_POST_DESIGN.md).
Publication and tag are separate maintainer-approved steps.

## Specifications and independent re-review

- Published [AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
  and [OpenID Signature Keys draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html),
  with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html),
  [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) and
  [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html). The bounded JSON
  subset, required signed type/digest, exact query component policy and
  mandatory replay store are SDK constraints, not general standards claims.
- [WG specifications](https://openid.net/wg/aauth/specifications/) still list
  draft 00. [Protocol PR #23](https://github.com/openid/aauth-protocol/pull/23)
  was open at review, not adopted. No ES256/RS256/ML-DSA expansion.
- An independent reviewer checked the cumulative implementation and found
  no blocking acceptance issue under the stated model. [API PR #11](https://github.com/cuichangquan/aauth-ruby/pull/11)
  corrected YAML serialization of sensitive results and maps the POST-only
  untrusted-issuer wire error to `invalid_jwt`, keeping its local diagnostic
  and the GET contract. The reviewer rechecked exact commit
  `4878200f989b299cadabc5b29920038a9b86c1ca` with no remaining source blocker.
- Feature history: [#9 signature binding](https://github.com/cuichangquan/aauth-ruby/pull/9),
  [#10 replay](https://github.com/cuichangquan/aauth-ruby/pull/10), and
  [#11 opt-in API](https://github.com/cuichangquan/aauth-ruby/pull/11).

## Reproducible quality gates

| Gate | Evidence |
| --- | --- |
| Existing GET and new API | Ruby 3.4.13 / 4.0.10 CI and installed-Gem demo. The GET suite and five prior demo outcomes are preserved; new API defaults off. |
| Independent interoperability | Installed-Gem Python/OpenSSL and Go standard library wire fixtures plus upstream Python aauth 0.6.0/signing 0.3.0 and Go aauth-go 0.3.0 fixtures. Exact body/identity and duplicate denial on the Ed25519 overlapping profile. See [fixture provenance](../research/post_wire/). |
| HTTPS ingress | [Isolated HAProxy 3.0.11 TCP/TLS passthrough to Node.js 22.24.0 HTTPS/HTTP 1.1](../examples/post_ingress/), Linux ARM64 on both Rubies. Verified TLS hostname/certificate, three ordinary signed requests with exact UTF-8 bytes and raw repeated/empty/absent query; five duplicate signed-header refusals (400), cap (413), replay (401). |
| Shared persistence | [PostgreSQL 17.12 probe](../examples/post_replay_store/), Linux ARM64 on both Rubies: two independent processes, one committed claim, duplicate refusal and preserved denial on reconnect. |
| Packaging | Candidate isolated installs run unchanged GET and all POST fixtures outside checkout. Use the final approved artifact and SHA-256 from the release handoff; this repository does not publish the Gem automatically. |

## Remaining limitations

No claim for HTTP/2, L7 proxy rewrites, compression, trailers, arbitrary Rack
normalization, live issuer discovery, production replay-store failover or
business exactly-once behavior. Only enable POST on ingress/store combinations
the deployer validates; a failed or uncertain reservation never authorizes
processing. Registry clean-install and public checksum cannot be recorded until
publication. The public Compose mode still pins v0.1.1, which supports GET only.
