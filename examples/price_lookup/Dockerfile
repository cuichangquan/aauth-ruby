# syntax=docker/dockerfile:1
ARG AAUTH_INSTALL_SOURCE=candidate
FROM ruby:3.4.13-bookworm AS base
WORKDIR /demo

FROM base AS package
WORKDIR /src
COPY . .
RUN gem build aauth.gemspec --output /tmp/aauth-candidate.gem

FROM base AS candidate
RUN --mount=type=bind,from=package,source=/tmp/aauth-candidate.gem,target=/tmp/aauth-candidate.gem \
    gem install --no-document --clear-sources --source https://rubygems.org /tmp/aauth-candidate.gem

FROM base AS rubygems
ENV AAUTH_EXPECTED_VERSION=0.1.1
RUN gem install --no-document --clear-sources --source https://rubygems.org aauth --version 0.1.1

FROM ${AAUTH_INSTALL_SOURCE} AS demo
COPY examples/price_lookup/demo.rb /demo/demo.rb
USER nobody
CMD ["ruby", "/demo/demo.rb"]
