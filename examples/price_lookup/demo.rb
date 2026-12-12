# frozen_string_literal: true

require "aauth"
require "base64"
require "json"
require "openssl"
require "securerandom"

# This fixture keeps an independent signing implementation to exercise the verifier.
# For the public AAuth::Signer API, see examples/signed_requests and docs/SIGNING.md.
module Example
  ISSUER = "https://provider.example"
  AUTHORITY = "shop.example"
  PATH = "/prices/tea"
  BUYER = "aauth:buyer@provider.example"
  VIEWER = "aauth:viewer@provider.example"
  KID = "demo-issuer"

  module_function

  def b64url(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  def public_jwk(key)
    spki = OpenSSL::ASN1.decode(key.public_to_der)
    { "kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64url(spki.value.fetch(1).value) }
  end

  def sign(provider, agent, subject, target, now)
    compact = [
      { typ: "aa-agent+jwt", alg: "Ed25519", kid: KID },
      {
        iss: ISSUER, sub: subject, dwk: "aauth-agent.json", jti: SecureRandom.uuid,
        iat: now, exp: now + 300, cnf: { jwk: public_jwk(agent) }
      }
    ].map { |value| b64url(JSON.generate(value)) }.join(".")
    compact += "." + b64url(provider.sign(nil, compact))

    path, query = target.split("?", 2)
    key = %(sig=jwt;jwt="#{compact}")
    components = '("@method" "@authority" "@path" "@query" "signature-key")'
    params = "#{components};created=#{now}"
    signature_base = [
      %("@method": GET),
      %("@authority": #{AUTHORITY}),
      %("@path": #{path}),
      %("@query": ?#{query}),
      %("signature-key": #{key}),
      %("@signature-params": #{params})
    ].join("\n")

    {
      "signature-input" => "sig=#{params}",
      "signature" => "sig=:#{Base64.strict_encode64(agent.sign(nil, signature_base))}:",
      "signature-key" => key
    }
  end

  def dispatch(verifier, target, headers)
    result = verifier.verify_request(method: "GET", authority: AUTHORITY, target: target, headers: headers, body: nil)
    unless result.success?
      raise "unverified identity exposed" unless result.issuer.nil? && result.agent_id.nil?

      return [401, nil, result.error, result.response_headers, nil]
    end

    # The same provider can vouch for many agents. This application chooses just one.
    identity = [result.issuer, result.agent_id]
    return [403, nil, nil, {}, identity] unless identity == [ISSUER, BUYER]

    match = /\A\/prices\/tea\?quantity=(3|4)\z/.match(target)
    raise "unexpected demo route" unless match

    [200, { quantity: Integer(match[1]), total_jpy: Integer(match[1]) * 500 }, nil, {}, identity]
  end
end

expected_version = ENV.fetch("AAUTH_EXPECTED_VERSION", "0.4.0")
installed = Gem.loaded_specs.fetch("aauth")
entrypoint = File.realpath(File.join(installed.full_gem_path, "lib", "aauth.rb"))
unless installed.version.to_s == expected_version &&
       $LOADED_FEATURES.any? { |path| path.end_with?("/aauth.rb") && File.realpath(path) == entrypoint }
  abort "expected the installed aauth #{expected_version} Gem"
end

provider = OpenSSL::PKey.generate_key("ED25519")
buyer = OpenSSL::PKey.generate_key("ED25519")
viewer = OpenSSL::PKey.generate_key("ED25519")
now = Time.now.to_i
jwks_uri = "#{Example::ISSUER}/jwks.json"
discovery = {
  "#{Example::ISSUER}/.well-known/aauth-agent.json" => JSON.generate(issuer: Example::ISSUER, jwks_uri: jwks_uri),
  jwks_uri => JSON.generate(keys: [Example.public_jwk(provider).merge("kid" => Example::KID)])
}
transport = ->(url) { discovery.fetch(url.to_s) }
verifier = AAuth::Verifier.new(trusted_issuers: [Example::ISSUER], transport: transport, clock: -> { now })
three = "#{Example::PATH}?quantity=3"
four = "#{Example::PATH}?quantity=4"
signed_three = Example.sign(provider, buyer, Example::BUYER, three, now)
signed_four = Example.sign(provider, buyer, Example::BUYER, four, now)
signed_viewer = Example.sign(provider, viewer, Example::VIEWER, three, now)

checks = [
  ["signed quantity 3", three, signed_three, 200, { quantity: 3, total_jpy: 1500 }],
  ["quantity changed without re-signing", four, signed_three, 401, nil],
  ["signed quantity 4", four, signed_four, 200, { quantity: 4, total_jpy: 2000 }],
  ["verified identity denied by application", three, signed_viewer, 403, nil],
  ["unsigned first request", three, {}, 401, nil]
]

checks.each do |name, target, headers, expected_status, expected_price|
  status, price, error, response_headers, identity = Example.dispatch(verifier, target, headers)
  raise "#{name}: unexpected HTTP status or price" unless status == expected_status && price == expected_price

  if name == "quantity changed without re-signing"
    raise "#{name}: expected invalid_signature" unless error == :invalid_signature
  elsif name == "verified identity denied by application"
    raise "#{name}: expected verified viewer" unless identity == [Example::ISSUER, Example::VIEWER]
  elsif name == "unsigned first request"
    raise "#{name}: expected challenge" unless error == :challenge
    requirement = response_headers.find { |key, _| key.casecmp?("AAuth-Requirement") }&.last
    raise "#{name}: missing challenge" unless requirement == "requirement=agent-token"
  end

  puts "#{status} #{name}#{price ? " (#{price[:total_jpy]} JPY)" : ""}"
end
