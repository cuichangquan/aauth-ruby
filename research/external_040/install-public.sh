#!/bin/sh
# One isolated install of the publicly distributed archive. No source build.
set -eu
umask 077
[ "$#" = 2 ] || { echo "usage: $0 /absolute/path/to/ruby /new/empty/gem-home" >&2; exit 2; }
case "$1:$2" in /*:/*) ;; *) echo "paths must be absolute" >&2; exit 2 ;; esac
ruby=$1
home=$2
gem="$(dirname "$ruby")/gem"
mkdir -p "$home"
[ -z "$(ls -A "$home")" ] || { echo "Gem home must be empty" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
while read -r sha file; do
  curl -fSs --proto '=https' --max-time 60 "https://rubygems.org/downloads/$file" -o "$file"
  printf '%s  %s\n' "$sha" "$file" | shasum -a 256 -c -
done <<'CHECKSUMS'
27337aeabad6ffae05c265c450490628ef3ebd4b67be58257393227588f5a97b base64-0.3.0.gem
e8c1b94bea1ed728e48909da4f89162d212ec948f614565aba09b09d6db4be15 fast-sfv-0.2.1.gem
a2ab9672e6cbaa7bee10e44324d77590d7320768870e7a4fa479d6f9c8993436 aauth-0.4.0.gem
CHECKSUMS
env -u RUBYLIB -u RUBYOPT -u RUBYGEMS_GEMDEPS GEM_HOME="$home" GEM_PATH="$home" "$ruby" "$gem" install --local --no-document \
  base64-0.3.0.gem fast-sfv-0.2.1.gem aauth-0.4.0.gem
