# Local Sidecat Go and AAuth Ruby Resource-Managed Access interoperability

This harness crosses an implementation boundary in both directions. It uses the
unmodified Go library at
[`v0.0.0-20261123083557-ca7b1026f01e`](https://pkg.go.dev/gitlab.com/sidecat-dev/aauth-go@v0.0.0-20261123083557-ca7b1026f01e),
the module's unmodified MIT-licensed example memory store (copied into a
temporary directory at run time), and the Ruby SDK on the supplied load path.
The Go module's pre-WG source pins are AAuth editor `70d6737` and Signature
Keys editor `69f5ba2`; the overlap demonstrated here is not draft-00
conformance. Go signs the optional capabilities declaration explicitly through
its supplementary-component API, matching the local Ruby RMA profile. For
Go's JSON POST the caller explicitly adds `content-type` and `content-digest`
to its signature profile.

```sh
# With the candidate and its dependencies already installed:
GO_BIN=/path/to/go RUBY_BIN=/path/to/ruby ./run.sh

# To check the source instead of the installed candidate:
RUBYLIB=/absolute/path/to/aauth-ruby/lib GO_BIN=/path/to/go RUBY_BIN=/path/to/ruby ./run.sh
```

The tool runs with no authentication to any external Resource or Agent Provider.
The Go proxy may be used to fetch pinned build dependencies; use its cached
modules and `GOPROXY=off` for offline reruns. Two distinct ephemeral signing
keys, one per implementation, and both Agent Tokens are generated from a local
Go Agent Provider. No credentials are written to logs. Ruby issuer queries
return fixture discovery and JWKS through the injected transport. The Go
Agent uses its own SDK's request, poll and replacement APIs. The Ruby Agent
uses the SDK's resource signer and defer/access header parser. An explicit
in-process fixture event simulates host-side consent; it does not exercise
real login, an actual user, persistence, concurrency, external service,
certificate validation or Rails. Requests are HTTPS-shaped, conveyed over a
local pipe or dispatched to Go httptest rather than over TLS sockets.

The source evidence was captured before the version bump: the reported
`AAuth 0.4.0` is the working tree's unchanged VERSION constant, not evidence
that the published v0.4.0 Gem contains the unreleased RMA profile.

Both directions exercise interaction → explicit simulated approval → signed
bodyless GET poll → session-authorized GET and JSON POST; compare exact
identity and received UTF-8 POST bytes. The Go Agent direction additionally
asserts credential replacement read from Ruby's response and applied to the
subsequent POST. No claim of hostile-input testing, live Sidecat RMA, store
correctness or production behavior is made.

## Clean installed-candidate Docker run

This optional recipe expects the same candidate archive used by the release
checks, copied into a temporary build context alongside the harness as
`aauth.gem` (not committed). Pass the independently recorded archive checksum.

```sh
docker build --build-arg RUBY_VERSION=3.4.13 \
  --build-arg AAUTH_ARCHIVE_SHA256="${AAUTH_ARCHIVE_SHA256:?}" -t aauth-rma-interop:34 .
docker run --rm --network none aauth-rma-interop:34
# Repeat using RUBY_VERSION=4.0.10 and the corresponding tag.
```

The image resolves its locked compiler modules and verified Gem dependencies
at build time only. This recipe was prepared but not executed in the
no-Docker cloud environment used for the source run.
