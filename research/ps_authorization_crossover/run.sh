#!/usr/bin/env bash
set -euo pipefail
dir=$(cd -- "$(dirname -- "$0")" && pwd)
go_checkout=$(cd -- "${1:?pass the local upstream Go checkout}" && pwd)
pin=ae3796e3d77803aae5b542fb89aa96288d9c5190
[[ $(git -C "$go_checkout" rev-parse HEAD) == "$pin" ]]
[[ -z $(git -C "$go_checkout" status --porcelain --untracked-files=normal) ]]
ruby_bin=${RUBY_BIN:-ruby}
go_bin=${GO_BIN:-go}
export AAUTH_FIXTURE=${AAUTH_FIXTURE:-"$dir/../ps_authorization_wire/ps_authorization.json"}
if [[ -z ${AAUTH_EXPECTED_VERSION:-} ]]; then
  export AAUTH_SOURCE=${AAUTH_SOURCE:-"$(cd -- "$dir/../.." && pwd)"}
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
chmod 700 "$work"
cp -- "$dir/peer.go" "$go_checkout/go.sum" "$work/"
sed '1s|github.com/aauth-dev/aauth-go|example.invalid/aauth-crossover|' "$go_checkout/go.mod" > "$work/go.mod"
(
  cd -- "$work"
  export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
  "$go_bin" mod edit -require=github.com/aauth-dev/aauth-go@v0.0.0 "-replace=github.com/aauth-dev/aauth-go=$go_checkout"
  "$go_bin" build -mod=readonly -o peer peer.go
)
"$ruby_bin" "$dir/bridge.rb" generate | "$work/peer" | "$ruby_bin" "$dir/bridge.rb" verify
