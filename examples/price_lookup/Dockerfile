# syntax=docker/dockerfile:1
ARG AAUTH_INSTALL_SOURCE=candidate
FROM ruby:3.4.13-bookworm AS base
WORKDIR /demo

FROM base AS package
WORKDIR /src
COPY . .
RUN gem build --strict aauth.gemspec --output /tmp/aauth-candidate.gem \
    && ruby -Ilib -raauth/version -e 'puts AAuth::VERSION' > /tmp/aauth-expected-version

FROM base AS candidate
ENV AAUTH_RUN_POST_DEMO=1
COPY --from=package /tmp/aauth-expected-version /demo/aauth-expected-version
RUN --mount=type=bind,from=package,source=/tmp/aauth-candidate.gem,target=/tmp/aauth-candidate.gem \
    gem install --no-document --clear-sources --source https://rubygems.org /tmp/aauth-candidate.gem

FROM base AS rubygems
ENV AAUTH_EXPECTED_VERSION=0.10.0 AAUTH_RUN_POST_DEMO=1
RUN gem install --no-document --clear-sources --source https://rubygems.org aauth --version 0.10.0

FROM ${AAUTH_INSTALL_SOURCE} AS demo
COPY examples/price_lookup/demo.rb /demo/demo.rb
USER nobody
CMD ["sh", "-ec", "if [ -f /demo/aauth-expected-version ]; then export AAUTH_EXPECTED_VERSION=$(cat /demo/aauth-expected-version); fi; ruby /demo/demo.rb; if [ \"$AAUTH_RUN_POST_DEMO\" = 1 ]; then ruby -raauth -e 'exec \"ruby\", File.join(Gem.loaded_specs.fetch(\"aauth\").full_gem_path, \"examples/post_wire/demo.rb\")'; fi"]
