#!/usr/bin/env bash
set -euo pipefail
dir=$(cd -- "$(dirname -- "$0")" && pwd)
export GOTOOLCHAIN=local
export AAUTH_SOURCE=${AAUTH_SOURCE:-"$(cd -- "$dir/../.." && pwd)"}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
chmod 700 "$work"
(cd "$dir" && "${GO_BIN:-go}" build -mod=readonly -o "$work/sidecat-peer" .)
"${RUBY_BIN:-ruby}" "$dir/bridge.rb" "$work/sidecat-peer"
