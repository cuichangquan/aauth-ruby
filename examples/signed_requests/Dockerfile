# syntax=docker/dockerfile:1
ARG RUBY_VERSION=3.4.13
FROM node:22-bookworm-slim AS node
FROM ruby:${RUBY_VERSION}-bookworm AS base

FROM base AS package
WORKDIR /build
COPY aauth.gemspec README.md README.ja.md CHANGELOG.md LICENSE ./
COPY lib lib
COPY docs docs
COPY examples examples
RUN gem build --strict aauth.gemspec --output /tmp/aauth-demo.gem

FROM base AS demo
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN --mount=type=bind,from=package,source=/tmp/aauth-demo.gem,target=/tmp/aauth-demo.gem \
    gem install --no-document --clear-sources --source https://rubygems.org /tmp/aauth-demo.gem
WORKDIR /demo
COPY examples/signed_requests/run.rb examples/signed_requests/ingress.cjs ./
USER nobody
CMD ["ruby", "run.rb"]
