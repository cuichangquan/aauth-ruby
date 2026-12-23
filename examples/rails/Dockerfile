# syntax=docker/dockerfile:1
ARG RUBY_VERSION=3.4.13
FROM node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node
FROM ruby:${RUBY_VERSION}-bookworm AS sdk
ARG AAUTH_RAILS_VERSION
ARG AAUTH_ARCHIVE_SHA256=""
ENV AAUTH_EXPECTED_VERSION=${AAUTH_RAILS_VERSION:-0.10.0}
WORKDIR /demo/rails
RUN --mount=type=bind,target=/input \
    set -eu && \
    if [ -n "$AAUTH_ARCHIVE_SHA256" ]; then \
      test "$(sha256sum /input/aauth.gem | cut -d ' ' -f 1)" = "$AAUTH_ARCHIVE_SHA256" && \
      gem install --no-document --clear-sources --source https://rubygems.org /input/aauth.gem; \
    else \
      gem install --no-document --clear-sources --source https://rubygems.org "aauth:$AAUTH_EXPECTED_VERSION"; \
    fi
COPY --from=node /usr/local/bin/node /usr/local/bin/node

FROM sdk AS get
RUN gem install --no-document --clear-sources --source https://rubygems.org railties:8.1.4.1 rack:3.2.7
COPY signed_requests/run.rb signed_requests/ingress.cjs /demo/signed_requests/
COPY rails/*.rb rails/check_fields.cjs ./
USER nobody
RUN node check_fields.cjs
CMD ["ruby", "check_get.rb"]

FROM get AS post
USER root
RUN gem install --no-document --clear-sources --source https://rubygems.org pg:1.6.3 json:2.19.9
COPY post_replay_store/postgres_store.rb /demo/post_replay_store/
USER nobody
CMD ["ruby", "check_post.rb"]

FROM post AS a2a
USER root
RUN gem install --no-document --clear-sources --source https://rubygems.org \
    activejob:8.1.4.1 agent2agent:2.0.0 regexp_parser:2.13.1 a2a-rails:0.5.1
USER nobody
CMD ["ruby", "check_a2a.rb"]
