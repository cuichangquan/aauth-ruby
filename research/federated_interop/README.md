# Independent Sidecat Go federation crossover

Development-only, synthetic, single-process policy adapters. The bounded
shared wire profile is Ed25519 and explicit scope, three JWTs in the
Person-Server-to-Access-Server request, and distinct issuer roles.
No mission, tenant, account, consent, deferred, hosted server or real
data/payment. The pinned Sidecat peer follows
[its editor-source manifest](https://gitlab.com/sidecat-dev/aauth-go/-/raw/ca7b1026f01e/SPECIFICATIONS.md),
not the exact published OpenID draft 00 baseline. This crossover is evidence
for the exercised common subset, not general protocol conformance.

## Reproduce

Ruby 3.4 or 4.0, installed runtime dependencies, OpenSSL, and Go 1.25+
are required. From this repository:

```sh
(cd research/federated_interop && GOTOOLCHAIN=local go mod download)
research/federated_interop/run.sh
```

Use `RUBY_BIN` and `GO_BIN` to pick explicit executables. By default Ruby
loads the repository. For an exact installed package from outside the checkout,
set `AAUTH_EXPECTED_VERSION` and the isolated `GEM_HOME` / `GEM_PATH`;
the harness then uses `require "aauth"` from that installed package.
Use `GOPROXY=off` after populating Go's module cache to prohibit downloads
during repeat checks. The Go module is pinned to
`v0.0.0-20261123083557-ca7b1026f01e`
(`ca7b1026f01ea7bed27b7a45935951be1473567b`) and uses the committed checksums.

## Evidence and limits

1. Ruby signs a PS-to-AS JSON POST with role-qualified PS key discovery.
   This request actually travels over IPv4 loopback TLS. The Ruby client
   trusts only the per-run certificate supplied by the child Go process, checks
   the certificate for the synthetic host `as.example`, and sets the exact
   signed authority; it does not query external DNS or use a proxy. The Go
   AS handler verifies the request, resolves independently scoped fixture keys,
   validates the three tokens and invokes policy. Its grant is bounded by the
   shorter presented-token lifetime. Go verifies its wire claims and signs
   GET and UTF-8 JSON POST, including the trailing newline. Ruby Resource
   admission accepts both under the expected scope and `(ps, sub)`.
2. Independently, Go mints the three role-specific fixtures, signs a PS
   request, and passes exact body bytes and singleton headers to Ruby.
   The Ruby AS validates those proofs, consumes one fixture issuance claim,
   and signs an AS grant. Go checks the grant with its
   `aauth-access.json` resolver entry, audience, PS, directed subject,
   agent key, requested scope, and presented-token lifetime.
3. After the verified TLS hop in (1), Go-to-Ruby Resource requests and
   the reverse AS exercise cross a local process pipe as request snapshots,
   not TLS. Key discovery uses exact in-memory fixture maps. This does not
   test public key discovery, non-fixture trust lifecycle, production policy,
   or a live PS/AS/Resource deployment.

All token-signing keys are deterministic public fixture labels, never real
credentials. The ephemeral TLS private key stays in the Go child process.
