# Releasing

This checklist does not publish anything automatically. The SDK targets
Agent Identity Access in the pinned draft-00 profile; see the README for
supported inputs and exclusions.

1. Verify the reviewed revision and passing CI for Ruby 3.4, Ruby 4.0 and
   the Docker demo. Use a clean checkout of the exact release commit.
2. Build the package with Ruby 3.4.13 and its bundled RubyGems. Use
   `SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" gem build --strict aauth.gemspec`.
   Record the toolchain, SHA-256 and the commit. Check the archived version,
   executable code, license, changelog, README commands and the demo.
3. Install those exact bytes in a fresh Gem home outside the repository.
   Run the packaged `examples/price_lookup/demo.rb` and verify all five
   expected cases. Never validate a path dependency in place of the archive.
4. Recheck the RubyGems name and version. Each publication is a separate
   maintainer decision. Once approved, publish only the already verified
   artifact, using the maintainer's normal RubyGems MFA workflow.
5. Download the exact published version, compare its SHA-256 and repeat the demo
   on both supported Ruby series. The public Docker target deliberately pins
   the currently published version until a maintainer updates that pin:
   `AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/price_lookup/compose.yml run --build --rm demo`.
6. Update the published smoke-run pin and README version to match the published Gem.
   Create the version tag on the exact release commit and publish a GitHub
   Release with the scope, limitations, verified results and public hash.
   Confirm the registry documentation link and record any pending checks.

The example makes no payments or network requests at runtime. Successful
fixtures and CI do not claim general AAuth conformance or live issuer integration.
