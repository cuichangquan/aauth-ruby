# syntax=docker/dockerfile:1
ARG RUBY_VERSION=3.4.13
FROM golang:1.26.4-bookworm AS go
FROM ruby:${RUBY_VERSION}-bookworm
ARG AAUTH_ARCHIVE_SHA256
ARG AAUTH_EXPECTED_VERSION=0.5.0
ENV GOTOOLCHAIN=local GOPATH=/opt/go-path GO_BIN=/usr/local/go/bin/go RUBY_BIN=/usr/local/bin/ruby
WORKDIR /interop
COPY --from=go /usr/local/go /usr/local/go
COPY main.go bridge.rb run.sh go.mod go.sum ./
RUN --mount=type=bind,source=aauth.gem,target=/input/aauth.gem \
    set -eu; \
    test -n "$AAUTH_ARCHIVE_SHA256"; \
    printf '%s  %s\n' "$AAUTH_ARCHIVE_SHA256" /input/aauth.gem | sha256sum --check; \
    cd /tmp; \
    gem fetch -v 0.3.0 base64 --clear-sources --source https://rubygems.org; \
    gem fetch -v 0.2.1 fast-sfv --clear-sources --source https://rubygems.org; \
    printf '%s  %s\n' \
      27337aeabad6ffae05c265c450490628ef3ebd4b67be58257393227588f5a97b base64-0.3.0.gem \
      e8c1b94bea1ed728e48909da4f89162d212ec948f614565aba09b09d6db4be15 fast-sfv-0.2.1.gem | sha256sum --check; \
    gem install --local --no-document base64-0.3.0.gem fast-sfv-0.2.1.gem /input/aauth.gem; \
    rm base64-0.3.0.gem fast-sfv-0.2.1.gem
RUN /usr/local/go/bin/go mod download
ENV GOPROXY=off GOSUMDB=off AAUTH_EXPECTED_VERSION=${AAUTH_EXPECTED_VERSION}
USER nobody
ENV GOCACHE=/tmp/go-build
CMD ["bash", "./run.sh"]
