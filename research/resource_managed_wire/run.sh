#!/usr/bin/env bash
# In-process protocol interoperability only; no external application calls.
set -euo pipefail
src="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
go_bin="${GO_BIN:-$(command -v go)}"
ruby_bin="${RUBY_BIN:-$(command -v ruby)}"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
for file in main.go bridge.rb go.mod go.sum; do cp -- "$src/$file" "$work/"; done
cd -- "$work"
mod=gitlab.com/sidecat-dev/aauth-go@v0.0.0-20261123083557-ca7b1026f01e
"$go_bin" mod download
dep="$("$go_bin" list -mod=readonly -m -f '{{.Dir}}' "$mod")"
cp -- "$dep/example/resourcesession/store.go" ./sidecat_example_store.go
"$go_bin" build -mod=readonly -trimpath -buildvcs=false -o ./interop .
"$go_bin" version
"$ruby_bin" --version
"$ruby_bin" -raauth -e 'actual = AAuth::VERSION; expected = ENV["AAUTH_EXPECTED_VERSION"]; abort "AAuth version mismatch" if expected && actual != expected; puts "AAuth #{actual}"'
"./interop" "$ruby_bin"
