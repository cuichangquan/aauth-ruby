# syntax=docker/dockerfile:1
ARG AAUTH_INSTALL_SOURCE=candidate
FROM ruby:3.4.13-bookworm AS base
WORKDIR /demo

FROM base AS package
WORKDIR /src
COPY . .
RUN gem build aauth.gemspec --output /tmp/aauth-0.1.0.gem

FROM base AS candidate
RUN --mount=type=bind,from=package,source=/tmp/aauth-0.1.0.gem,target=/tmp/aauth-0.1.0.gem \
    gem install --no-document --clear-sources --source https://rubygems.org /tmp/aauth-0.1.0.gem

FROM base AS rubygems
RUN gem install --no-document --clear-sources --source https://rubygems.org aauth --version 0.1.0

FROM ${AAUTH_INSTALL_SOURCE} AS demo
COPY examples/price_lookup/demo.rb /demo/demo.rb
USER nobody
CMD ["ruby", "/demo/demo.rb"]
