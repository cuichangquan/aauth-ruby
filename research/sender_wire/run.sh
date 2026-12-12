#!/bin/sh
# Offline once pinned dependencies have been prepared. Test credentials never leave the temporary directory.
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo="$here/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
: "${PYTHON:?set PYTHON to the pinned upstream Python virtualenv executable}"
: "${GO_INTEROP:?set GO_INTEROP to the built pinned Go test executable}"
RUBY_BIN=${RUBY_BIN:-ruby}
ruby_sdk() {
  "$RUBY_BIN" -I "$repo/lib" "$@"
}
"$PYTHON" "$here/python_sdk.py" credentials > "$tmp/test-credentials.json"
ruby_sdk "$here/ruby_signer.rb" "$tmp/test-credentials.json" > "$tmp/ruby-wire.json"
"$PYTHON" "$here/python_sdk.py" verify < "$tmp/ruby-wire.json"
"$GO_INTEROP" verify < "$tmp/ruby-wire.json"
"$PYTHON" "$here/python_sdk.py" generate > "$tmp/python-wire.json"
ruby_sdk "$here/ruby_verifier.rb" < "$tmp/python-wire.json"
"$GO_INTEROP" generate > "$tmp/go-wire.json"
ruby_sdk "$here/ruby_verifier.rb" < "$tmp/go-wire.json"
