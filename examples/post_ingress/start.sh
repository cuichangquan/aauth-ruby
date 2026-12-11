#!/bin/sh
set -eu
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=shop.example \
    -addext subjectAltName=DNS:shop.example -addext basicConstraints=critical,CA:TRUE \
    -keyout /tmp/fixture.key -out /tmp/fixture.crt >/dev/null 2>&1
ruby examples/post_ingress/fixture.rb
exec node examples/post_ingress/origin.cjs
