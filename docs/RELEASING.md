# Releasing

This checklist does not publish anything automatically. The SDK targets the
pinned draft-00 access-mode profiles; see the README for exclusions.

## Before publication

1. Review the exact main revision. Require ordinary CI on Ruby 3.4 and 4.0,
   the TLS/TCP-relay Docker demo, and the independent [sender-wire workflow](../.github/workflows/interop.yml).
   The latter exercises 12 bidirectional cases on each Ruby with an installed
   Gem, synthetic keys and pinned Python/Go SDK dependencies. It is not a live
   issuer check or the four packaged POST fixtures.
2. On a clean checkout of that exact commit, build once using Ruby 3.4.13 and
   its bundled RubyGems:
   `SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" gem build --strict aauth.gemspec`.
   Record the commit, toolchain and SHA-256. Before publication use
   `ruby script/check_candidate.rb FILE CANDIDATE_VERSION PUBLISHED_VERSION`
   to check archive version/source, both archived READMEs, the matching
   unreleased changelog entry and the old public pin. Keep the repository's
   RubyGems-mode Docker stages on the available version until bytes are verified.
3. Use that **same archive** on Ruby 3.4 and 4.0 in fresh Gem homes outside the
   checkout. Stage approved dependencies before disabling runtime networking.
   Run the installed five GET and four POST fixtures with
   `AAUTH_EXPECTED_VERSION` set to the candidate version; the demos verify the
   version and loaded library path. Run the isolated signed HTTPS demo from the
   reviewed commit with the same expected version and installed Gem, not a source path. Verify signed
   GET/POST 200, unsigned 401 and app policy 403.

The read-only [Release archive workflow](../.github/workflows/archive.yml)
runs these checks on a versioned unreleased entry. It also runs Rails GET,
shared-store POST and A2A from the unpacked Gem, installing the same archive
in the containers. Use the artifact from the exact **main push** after every
check passes. The artifact contains the Gem and expires after 14 days. The
ZIP checksum is different from the Gem SHA-256 printed in the step summary.
To repeat the checks on Linux with Docker Compose and Ruby installed, run
`sh script/verify_archive.sh FILE VERSION SHA256` on a reviewed package.

## After explicit maintainer approval

4. Check RubyGems name, version and SHA-256 again; publish only the approved
   file using the maintainer's normal RubyGems MFA workflow. No automatic
   publication and no tagging before approval.
5. Download the **public archive**, compare its SHA-256 to the approved bytes
   and stop if it differs. Clean-install that exact file in both Ruby versions
   and repeat the receiver fixtures and controlled HTTPS check. Do not use the
   old stock registry-mode Compose pin as a substitute for verifying the file.
   Select **Run workflow** on Release archive at that main revision with the
   approved Gem SHA-256, or check the downloaded file locally with the same
   script. The manual workflow only downloads and checks the public archive.
For v0.7.0 also require the [PS Authorization archive workflow](../.github/workflows/ps-authorization.yml).
It installs one archive and uses the demo extracted from that archive on both
Ruby versions with isolated Docker loopback TLS. For publication use the
same **main-push** artifact that passed the candidate checks; rerun the
downloaded-public check after the Gem has been made available. This does not
publish the Gem or attest interoperability against a hosted PS.
6. Tag the exact source commit and publish the GitHub Release with scope,
   limitations, verification results and the public hash. Confirm the
   registry documentation link and record outstanding checks.
7. In a follow-up documentation PR, update the price lookup, signed requests
   and Rails Docker pins, documentation status, version links and changelog
   date. The packaged Rails Dockerfile keeps the pre-release public pin.
   Show `AAUTH_RAILS_VERSION` explicitly in both READMEs and the release notes
   for users running the examples from the installed Gem. Verify
   `AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/price_lookup/compose.yml run --build --rm demo`
   and
   `AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/signed_requests/compose.yml run --build --rm demo`.
   Run `sh examples/rails/run.sh` with the updated registry pin as well.
   Never move the published tag to a later documentation commit.

Examples do not make payments. Fixture, CI and controlled TLS results are
not evidence of general AAuth conformance or interoperability with a live issuer.
