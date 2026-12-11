ARG RUBY_VERSION=3.4.13
FROM node:22-bookworm-slim AS node
FROM ruby:${RUBY_VERSION}-bookworm
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN gem install --no-document --clear-sources --source https://rubygems.org fast-sfv -v 0.2.1 && \
    gem install --no-document --clear-sources --source https://rubygems.org base64 -v 0.3.0
WORKDIR /src
CMD ["sh", "examples/post_ingress/start.sh"]
