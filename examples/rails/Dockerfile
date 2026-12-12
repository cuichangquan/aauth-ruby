# syntax=docker/dockerfile:1
ARG RUBY_VERSION=3.4.13
FROM node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node
FROM ruby:${RUBY_VERSION}-bookworm
WORKDIR /demo/rails
RUN gem install --no-document --clear-sources --source https://rubygems.org \
    aauth:0.3.1 railties:8.1.4.1 rack:3.2.7
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY signed_requests/run.rb signed_requests/ingress.cjs /demo/signed_requests/
COPY rails/*.rb rails/check_fields.cjs ./
USER nobody
RUN node check_fields.cjs
CMD ["ruby", "check_get.rb"]
