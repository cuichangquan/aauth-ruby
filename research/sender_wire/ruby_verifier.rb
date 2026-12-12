# frozen_string_literal: true

require_relative "ruby_sdk"
require "base64"
require "json"

# Used only for a single sequential test in this offline fixture harness.
class FixtureReplayStore
  def initialize = @seen = {}

  def claim(key:, expires_at:)
    return :duplicate if @seen.key?(key)

    @seen[key] = expires_at
    :accepted
  end
end

data = JSON.parse($stdin.read)
issuer = data.fetch("issuer")
abort "unexpected fixture issuer" unless %w[https://python-sender.example https://go-sender.example].include?(issuer)
transport = lambda do |url|
  case url
  when "#{issuer}/.well-known/aauth-agent.json" then JSON.generate(issuer: issuer, jwks_uri: "#{issuer}/keys")
  when "#{issuer}/keys" then JSON.generate(data.fetch("jwks"))
  else abort "unexpected test key URL"
  end
end
profile = AAuth::PostProfile.new(replay_store: FixtureReplayStore.new, replay_namespace: "sender-wire-local-only")
verifier = AAuth::Verifier.new(trusted_issuers: [issuer], transport: transport,
                               clock: -> { data.fetch("now") }, post: profile)
count = Hash.new(0)
data.fetch("requests").each do |fixture|
  method = fixture.fetch("method")
  abort "unexpected method" unless %w[GET POST].include?(method)
  body = fixture["body_b64"] && Base64.strict_decode64(fixture.fetch("body_b64"))
  input = {method: method, authority: fixture.fetch("authority"), target: fixture.fetch("target"),
           headers: fixture.fetch("headers"), body: body}
  result = method == "GET" ? verifier.verify_request(**input) : verifier.verify_post_request(**input)
  abort "#{method} not verified: #{result.error}" unless result.success? && result.agent_id == data.fetch("agent_id")
  abort "verified body differs" if method == "POST" && result.verified_body != body
  count[method] += 1
  puts "PASS #{issuer} -> Ruby: #{method} #{fixture.fetch('target')}"
end
abort "incomplete request matrix" unless count == {"GET" => 1, "POST" => 1}
puts "PASS #{issuer} upstream -> Ruby: 1 GET, 1 POST (identity and exact body)"
