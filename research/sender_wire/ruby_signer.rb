# frozen_string_literal: true

require_relative "ruby_sdk"
require "base64"
require "json"
require "openssl"

abort "usage: ruby ruby_signer.rb test-credentials.json" unless ARGV.length == 1
credential = JSON.parse(File.binread(ARGV.fetch(0)))
abort "synthetic issuer only" unless credential.fetch("issuer") == "https://python-sender.example"

authority = "shop.example"
signer = AAuth::Signer.new(
  authority: authority,
  private_key: OpenSSL::PKey.read(credential.fetch("agent_private_pem")),
  agent_token: credential.fetch("token"),
  clock: -> { credential.fetch("now") }
)
cases = [
  ["GET", "/prices/tea", nil],
  ["GET", "/prices/tea%2Fleaf?tag=first&tag=%E8%8C%B6", nil],
  ["POST", "/prices/tea", "{\"tea\": \"玉露\", \"quantity\": 4}\n"],
  ["POST", "/prices/tea%2Fleaf?tag=first&tag=%E8%8C%B6", "{\n  \"tea\": \"玄米茶\", \"quantity\": 3\n}\n"]
]
requests = cases.map do |method, target, body|
  signed = signer.sign_request(method: method, target: target, body: body)
  abort "Ruby signer altered request" unless
    signed.method == method && signed.target == target && signed.authority == authority && signed.body == body&.b
  {
    method: signed.method, target: signed.target, authority: signed.authority,
    headers: signed.headers, body_b64: signed.body && Base64.strict_encode64(signed.body)
  }
end
puts JSON.generate(credential.slice("now", "issuer", "agent_id", "jwks").merge("requests" => requests))
