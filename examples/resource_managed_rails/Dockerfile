# syntax=docker/dockerfile:1
ARG RUBY_VERSION=3.4.13
FROM node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node
FROM ruby:${RUBY_VERSION}-bookworm
ARG AAUTH_ARCHIVE_SHA256
ARG AAUTH_EXPECTED_VERSION=0.5.0
ENV AAUTH_EXPECTED_VERSION=${AAUTH_EXPECTED_VERSION}
WORKDIR /demo/resource_managed_rails
RUN --mount=type=bind,target=/input \
    set -eu; \
    test -n "$AAUTH_ARCHIVE_SHA256"; \
    printf '%s  %s\n' "$AAUTH_ARCHIVE_SHA256" /input/aauth.gem | sha256sum --check --strict; \
    gem install --no-document --clear-sources --source https://rubygems.org /input/aauth.gem; \
    gem install --no-document --clear-sources --source https://rubygems.org railties:8.1.4.1 rack:3.2.7
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY signed_requests/run.rb /demo/signed_requests/run.rb
COPY resource_managed_rails/*.rb resource_managed_rails/ingress.cjs ./
USER nobody
CMD ["ruby", "check.rb"]
