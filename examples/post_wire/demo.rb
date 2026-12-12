# frozen_string_literal: true

require "aauth"
require "base64"
require "json"

# In-memory single-process fixture store. Never use it for app admission.
class DemoReplayStore
  def initialize = @claims = {}

  def claim(key:, expires_at:)
    return :duplicate if @claims.key?(key)

    @claims[key] = expires_at
    :accepted
  end
end

expected = ENV.fetch("AAUTH_EXPECTED_VERSION", "0.3.1")
spec = Gem.loaded_specs.fetch("aauth")
entry = File.realpath(File.join(spec.full_gem_path, "lib", "aauth.rb"))
unless spec.version.to_s == expected &&
       $LOADED_FEATURES.any? { |path| path.end_with?("/aauth.rb") && File.realpath(path) == entry }
  abort "expected installed aauth #{expected}"
end

%w[python go python_sdk go_sdk].each do |language|
  fixture = JSON.parse(File.binread(File.join(__dir__, "fixtures", "#{language}_post.json")))
  issuer = fixture.fetch("issuer")
  jwks_uri = "#{issuer}/keys"
  transport = lambda do |url|
    case url
    when "#{issuer}/.well-known/aauth-agent.json" then JSON.generate("issuer" => issuer, "jwks_uri" => jwks_uri)
    when jwks_uri then JSON.generate(fixture.fetch("jwks"))
    else abort "unexpected test issuer request"
    end
  end
  profile = AAuth::PostProfile.new(replay_store: DemoReplayStore.new, replay_namespace: "local-fixture-only")
  verifier = AAuth::Verifier.new(trusted_issuers: [issuer], transport: transport,
                                 clock: -> { fixture.fetch("now") }, post: profile)
  request = {method: fixture.fetch("method"), authority: fixture.fetch("authority"), target: fixture.fetch("target"),
             headers: fixture.fetch("headers"), body: Base64.strict_decode64(fixture.fetch("body_b64"))}
  result = verifier.verify_post_request(**request)
  abort "#{language}: rejected fixture (#{result.error})" unless result.success?
  abort "#{language}: snapshot or identity mismatch" unless result.verified_body == request[:body] &&
    result.verified_body.frozen? && result.agent_id == fixture.fetch("agent_id")
  duplicate = verifier.verify_post_request(**request)
  abort "#{language}: replay was not safely denied" unless duplicate.error == :replay_detected &&
    duplicate.verified_body.nil? && duplicate.agent_id.nil?
  puts "PASS #{language}: signed POST, exact verified bytes, duplicate rejected"
end
