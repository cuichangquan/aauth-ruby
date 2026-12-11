# frozen_string_literal: true

require_relative "../../lib/aauth"

# Single-threaded, in-memory only for this ingress fixture. NOT a deployment store.
class ProbeStore
  def initialize = @claims = {}
  def claim(key:, expires_at:)
    return :duplicate if @claims.key?(key)
    @claims[key] = expires_at
    :accepted
  end
end

issuer = "https://provider.example"
jwk = JSON.parse(File.read("/tmp/fixture-jwk.json"))
transport = lambda do |url|
  case url
  when "#{issuer}/.well-known/aauth-agent.json"
    JSON.generate("issuer" => issuer, "jwks_uri" => "#{issuer}/keys")
  when "#{issuer}/keys"
    JSON.generate("keys" => [jwk])
  else
    raise "unexpected fixture issuer URL"
  end
end
profile = AAuth::PostProfile.new(replay_store: ProbeStore.new, replay_namespace: "ingress-fixture-v1")
check = AAuth::Verifier.new(trusted_issuers: [issuer], transport: transport, clock: -> { 1_800_000_000 }, post: profile)
STDOUT.sync = true
STDIN.each_line do |line|
  req = JSON.parse(line, symbolize_names: true)
  target = req.fetch(:target)
  req[:headers] = req.fetch(:headers).transform_keys(&:to_s)
  req[:body] = Base64.strict_decode64(req.fetch(:body))
  result = check.verify_post_request(**req)
  unless result.success?
    puts JSON.generate(status: result.error == :replay_unavailable ? 503 : 401,
                       headers: result.response_headers, response: {})
    next
  end
  # Host policy and parser consume only the verifier's accepted identity/body.
  unless result.agent_id == "aauth:Tea@provider.example"
    puts JSON.generate(status: 403, headers: {}, response: {})
    next
  end
  body = result.verified_body
  parsed = JSON.parse(body.dup.force_encoding(Encoding::UTF_8), allow_duplicate_key: false)
  puts JSON.generate(status: 200, headers: {},
                     response: {target: target, sha256: OpenSSL::Digest::SHA256.hexdigest(body),
                                bytes: body.bytesize, quantity: parsed.fetch("quantity")})
end
