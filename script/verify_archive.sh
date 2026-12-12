#!/bin/sh
# Run only on a reviewed Gem with a known SHA-256. No registry fallback.
set -eu
if [ "$#" -ne 3 ]; then
  echo "usage: sh script/verify_archive.sh FILE VERSION SHA256" >&2
  exit 1
fi
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
cp "$1" "$scratch/aauth.gem"
export AAUTH_RAILS_VERSION="$2" AAUTH_ARCHIVE_SHA256="$3"
cd "$scratch"
test "$(sha256sum aauth.gem | cut -d ' ' -f 1)" = "$AAUTH_ARCHIVE_SHA256"
ruby -rfileutils -rrubygems/package -e '
  package = Gem::Package.new("aauth.gem")
  package.verify
  abort "unexpected package" unless package.spec.name == "aauth" && package.spec.version.to_s == ARGV.fetch(0)
  package.extract_files("unpacked")
' "$AAUTH_RAILS_VERSION"
cd unpacked/examples
cp ../../aauth.gem .
for RUBY_VERSION in 3.4.13 4.0.10; do
  export RUBY_VERSION
  echo "Checking aauth $AAUTH_RAILS_VERSION ($AAUTH_ARCHIVE_SHA256) on Ruby $RUBY_VERSION"
  docker build --target sdk --build-arg RUBY_VERSION --build-arg AAUTH_RAILS_VERSION \
    --build-arg AAUTH_ARCHIVE_SHA256 --iidfile "$scratch/image" -f rails/Dockerfile .
  docker run --rm --network none --read-only --tmpfs /tmp:mode=1777 --user nobody \
    "$(cat "$scratch/image")" sh -ec '
      root="$(ruby -raauth -e "puts Gem.loaded_specs.fetch(%q[aauth]).full_gem_path")"
      ruby "$root/examples/price_lookup/demo.rb"
      ruby "$root/examples/post_wire/demo.rb"
      ruby "$root/examples/signed_requests/run.rb"
    '
  sh rails/run.sh
done
