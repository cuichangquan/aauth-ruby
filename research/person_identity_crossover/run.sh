#!/usr/bin/env bash
set -euo pipefail
src="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
go_bin="${GO_BIN:-$(command -v go)}"
ruby_bin="${RUBY_BIN:-$(command -v ruby)}"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
for file in main.go bridge.go bridge.rb go.mod go.sum; do cp -- "$src/$file" "$work/"; done
cd -- "$work"
export GOTOOLCHAIN=local GOPROXY=off
"$go_bin" build -mod=readonly -trimpath -buildvcs=false -o ./interop .
"$go_bin" version
"$ruby_bin" --version
"$ruby_bin" -raauth -e 'actual = AAuth::VERSION; expected = ENV["AAUTH_EXPECTED_VERSION"]; abort "AAuth version mismatch" if expected && actual != expected; puts "AAuth #{actual}"'
"./interop" "$ruby_bin"
