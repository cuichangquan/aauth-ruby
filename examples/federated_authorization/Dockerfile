# syntax=docker/dockerfile:1
ARG RUBY_VERSION=3.4.13
FROM ruby:${RUBY_VERSION}-bookworm

ARG AAUTH_INSTALL_SOURCE=rubygems
ARG AAUTH_EXPECTED_VERSION=0.10.0
ARG AAUTH_ARCHIVE_SHA256
ENV AAUTH_EXPECTED_VERSION=${AAUTH_EXPECTED_VERSION}

RUN --mount=type=bind,target=/input \
    set -eu; \
    case "$AAUTH_INSTALL_SOURCE" in \
      rubygems) gem install --no-document --clear-sources --source https://rubygems.org aauth --version "$AAUTH_EXPECTED_VERSION" ;; \
      archive) \
        test -n "$AAUTH_ARCHIVE_SHA256"; \
        printf '%s  %s\n' "$AAUTH_ARCHIVE_SHA256" /input/aauth.gem | sha256sum --check --strict; \
        gem install --no-document --clear-sources --source https://rubygems.org /input/aauth.gem ;; \
      *) echo "Set AAUTH_INSTALL_SOURCE to rubygems or archive" >&2; exit 2 ;; \
    esac
WORKDIR /demo
COPY check.rb local_tls.rb ./
USER nobody
CMD ["ruby", "check.rb"]
