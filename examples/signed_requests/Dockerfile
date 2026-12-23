# syntax=docker/dockerfile:1
ARG AAUTH_INSTALL_SOURCE=candidate
ARG RUBY_VERSION=3.4.13
FROM node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node
FROM ruby:${RUBY_VERSION}-bookworm AS base

FROM base AS package
WORKDIR /build
COPY aauth.gemspec README.md README.ja.md CHANGELOG.md LICENSE ./
COPY lib lib
COPY docs docs
COPY examples examples
RUN gem build --strict aauth.gemspec --output /tmp/aauth-demo.gem

FROM base AS candidate
RUN --mount=type=bind,from=package,source=/tmp/aauth-demo.gem,target=/tmp/aauth-demo.gem \
    gem install --no-document --clear-sources --source https://rubygems.org /tmp/aauth-demo.gem
FROM base AS rubygems
RUN gem install --no-document --clear-sources --source https://rubygems.org aauth --version 0.10.0

FROM ${AAUTH_INSTALL_SOURCE} AS demo
COPY --from=node /usr/local/bin/node /usr/local/bin/node
WORKDIR /demo
COPY examples/signed_requests/run.rb examples/signed_requests/ingress.cjs ./
USER nobody
CMD ["ruby", "run.rb"]
