# frozen_string_literal: true

# Offline interoperability experiment. Only the four checked-in vectors are inputs.
# The issuer key set and the test clock are fixtures. This is not a server API.
require "base64"
require "digest"
require "fast/sfv"
require "json"
require "jwt/eddsa"
require "linzer"
require "net/http"
require "openssl"

module Probe
  module_function

  def public_bytes(jwk)
    raise "Expected an Ed25519 public JWK" unless
      jwk.values_at("alg", "kty", "crv") == %w[Ed25519 OKP Ed25519] && !jwk.key?("d")

    raw = Base64.urlsafe_decode64(jwk.fetch("x"))
    raise "Unexpected key size" unless raw.bytesize == 32

    raw
  end

  def http_key(jwk)
    # RFC 8410 SubjectPublicKeyInfo for an Ed25519 public key.
    oid = OpenSSL::ASN1::ObjectId.new("1.3.101.112")
    spki = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Sequence.new([oid]),
      OpenSSL::ASN1::BitString.new(public_bytes(jwk))
    ])
    Linzer.new_ed25519_public_key(spki.to_der)
  end

  def agent_claims(compact, provider_keys, now)
    # Use only the protected header to select a key from the fixture.
    header = JSON.parse(Base64.urlsafe_decode64(compact.split(".").first))
    raise "Unexpected token header" unless header.values_at("typ", "alg") == %w[aa-agent+jwt Ed25519]

    jwk = provider_keys.find { |k| k.fetch("kid") == header.fetch("kid") }
    raise "Unknown provider key" unless jwk

    # The recorded JWT has a historical expiry. Compare to the fixture clock below.
    key = Ed25519::VerifyKey.new(public_bytes(jwk))
    claims, = JWT.decode(compact, key, true, algorithm: "Ed25519", verify_expiration: false)
    raise "Unexpected issuer or discovery name" unless
      claims.values_at("iss", "dwk") == ["https://provider.example", "aauth-agent.json"]
    raise "Unexpected test subject" unless claims.fetch("sub") == "aauth:buyer@provider.example"
    raise "Missing token metadata" unless claims.fetch("iat").is_a?(Integer) && !claims.fetch("jti").empty?
    raise JWT::ExpiredSignature unless claims.fetch("exp") > now

    claims
  end

  def verify(request, provider_keys, now)
    raise "Expected a GET fixture" unless request.fetch("method") == "GET"

    headers = request.fetch("headers")
    return :challenge if headers.empty?

    entries = Fast::SFV.parse_dict(headers.fetch("signature-key"))
    raise "Expected one key" unless entries.size == 1

    label, entry = entries.first
    raise "Expected jwt scheme" unless entry.value.is_a?(Fast::SFV::Token) && entry.value == "jwt"

    sig = Linzer::Signature.build(headers.dup, label: label)
    required = %w[@method @authority @path signature-key]
    query = request.fetch("query")
    required << "@query" unless query.empty?
    return :invalid_input unless (required - sig.components).empty?

    created = sig.parameters.fetch("created")
    raise "Unexpected signature parameters" unless created.is_a?(Integer) && sig.parameters.keys == ["created"]
    return :clock_skew if created > now + 60
    return :invalid_signature if created < now - 60

    claims = agent_claims(entry.params.fetch("jwt"), provider_keys, now)
    signing_key = http_key(claims.fetch("cnf").fetch("jwk"))
    # Construct an in-memory message only. Net::HTTP never opens a connection.
    url = "https://#{request.fetch('authority')}#{request.fetch('path')}#{query}"
    message = Linzer::Message.new(Net::HTTP::Get.new(URI(url), headers))
    raise "Unexpected verifier return" unless Linzer.verify(signing_key, message, sig)

    claims.values_at("iss", "sub")
  rescue JWT::ExpiredSignature
    :expired_jwt
  rescue JWT::VerificationError
    :invalid_jwt
  rescue Linzer::VerifyError
    :invalid_signature
  end
end

file = File.join(__dir__, "fixtures.json")
data = JSON.parse(File.read(file))
three, four, plain, encoded = data.fetch("requests")
keys = data.fetch("jwks").fetch("keys")
now = data.fetch("now")
identity = data.values_at("issuer", "agent_id")
outcomes = {}
check = lambda do |name, expected, actual|
  raise "#{name} expected #{expected.inspect}, got #{actual.inspect}" unless expected == actual

  outcomes[name] = actual
end

check.call("signed_quantity_3", identity, Probe.verify(three, keys, now))
check.call("changed_quantity_without_resigning", :invalid_signature,
           Probe.verify(three.merge("query" => "?quantity=4"), keys, now))
check.call("signed_quantity_4", identity, Probe.verify(four, keys, now))
check.call("without_query", identity, Probe.verify(plain, keys, now))
check.call("encoded_and_repeated_parameters", identity, Probe.verify(encoded, keys, now))
check.call("added_query_not_covered", :invalid_input,
           Probe.verify(plain.merge("query" => "?quantity=3"), keys, now))
check.call("unsigned_initial_request", :challenge, Probe.verify(three.merge("headers" => {}), keys, now))
check.call("created_60_seconds_ago", identity, Probe.verify(three, keys, now + 60))
check.call("created_61_seconds_ago", :invalid_signature, Probe.verify(three, keys, now + 61))
check.call("created_60_seconds_ahead", identity, Probe.verify(three, keys, now - 60))
check.call("created_61_seconds_ahead", :clock_skew, Probe.verify(three, keys, now - 61))

reordered = encoded.fetch("query").sub("tag=first&tag=second", "tag=second&tag=first")
check.call("reordered_repeated_parameters", :invalid_signature,
           Probe.verify(encoded.merge("query" => reordered), keys, now))

# A second signature label must not replace the one selected by Signature-Key.
# Put the signature of a different fixture first so selecting it cannot pass.
extra = three.fetch("headers").dup
%w[signature-input signature].each do |field|
  other = four.fetch("headers").fetch(field).sub(/\Asig=/, "other=")
  extra[field] = "#{other}, #{extra.fetch(field)}"
end
check.call("select_matching_label", identity, Probe.verify(three.merge("headers" => extra), keys, now))

# Isolate JWT checks from the much shorter HTTP signature time window.
token = Fast::SFV.parse_dict(three.fetch("headers").fetch("signature-key")).fetch("sig").params.fetch("jwt")
claims = Probe.agent_claims(token, keys, now)
begin
  Probe.agent_claims(token, keys, claims.fetch("exp"))
  raise "Expected a rejection at the exact JWT expiry"
rescue JWT::ExpiredSignature
  outcomes["agent_token_at_expiry"] = :expired_jwt
end
other_keys = [keys.first.merge("x" => claims.fetch("cnf").fetch("jwk").fetch("x"))]
check.call("wrong_provider_public_key", :invalid_jwt, Probe.verify(three, other_keys, now))

puts JSON.pretty_generate(
  ruby: RUBY_DESCRIPTION,
  openssl: OpenSSL::OPENSSL_LIBRARY_VERSION,
  gems: %w[linzer jwt jwt-eddsa ed25519 fast-sfv starry].to_h { |g| [g, Gem.loaded_specs.fetch(g).version.to_s] },
  fixture_sha256: Digest::SHA256.file(file).hexdigest,
  checks_passed: outcomes.size,
  outcomes: outcomes
)
