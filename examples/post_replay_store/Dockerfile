ARG RUBY_VERSION=3.4.13
FROM ruby:${RUBY_VERSION}-bookworm
RUN gem install --no-document --clear-sources --source https://rubygems.org pg -v 1.6.3 && \
    gem install --no-document --clear-sources --source https://rubygems.org fast-sfv -v 0.2.1 && \
    gem install --no-document --clear-sources --source https://rubygems.org base64 -v 0.3.0
