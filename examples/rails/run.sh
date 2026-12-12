#!/bin/sh
# Run the three published-Gem examples without sharing a database across runs.
set -eu
cd "$(dirname "$0")"
project="aauth-rails-$$"
compose_post() {
  docker compose -p "$project" -f post.yml "$@"
}

docker compose -p "${project}-get" -f compose.yml run --build --rm demo
trap 'compose_post down -v' EXIT
compose_post run --build --rm post
compose_post run --build --rm a2a
