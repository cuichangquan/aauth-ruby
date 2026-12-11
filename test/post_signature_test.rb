# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"

class PostSignatureTest < Minitest::Test
  ISSUER = "https://provider.example"
  AGENT_ID = "aauth:Tea@provider.example"
  NOW = 1_800_000_000
  BODY = %({"tea":"玉露","quantity":3}\n)
  BASE_COMPONENTS = %w[@method @authority @path signature-key content-digest content-type].freeze

  def setup
    @provider = OpenSSL::PKey.generate_key("ED25519")
    @agent = OpenSSL::PKey.generate_key("ED25519")
    @now = NOW
    @calls = []
    @verifier = verifier
  end

  def verifier(**options)
    AAuth::Verifier.new(trusted_issuers: [ISSUER], clock: -> { @now }, transport: method(:fetch), **options)
  end

  def fetch(url)
    @calls << url
    case url
    when "#{ISSUER}/.well-known/aauth-agent.json"
      JSON.generate("issuer" => ISSUER, "jwks_uri" => "#{ISSUER}/keys")
    when "#{ISSUER}/keys"
      JSON.generate("keys" => [jwk(@provider, "provider")])
    else
      flunk("unexpected issuer IO")
    end
  end

  def b64url(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

  def jwk(key, kid)
    raw = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
    {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64url(raw), "kid" => kid}
  end

  # Offline synthetic issuer and signer exercising ordinary standards-shaped POSTs.
  def signed(target: "/orders?tag=one&tag=%E8%8C%B6", body: BODY, media_type: "Application/JSON",
             components: nil, signer: @agent, created: NOW)
    protected_header = b64url(JSON.generate("alg" => "Ed25519", "kid" => "provider", "typ" => "aa-agent+jwt"))
    claims = b64url(JSON.generate("iss" => ISSUER, "sub" => AGENT_ID, "jti" => "test-token",
                                  "iat" => NOW, "exp" => NOW + 300, "dwk" => "aauth-agent.json",
                                  "cnf" => {"jwk" => jwk(@agent, "agent")}))
    token_input = "#{protected_header}.#{claims}"
    compact = "#{token_input}.#{b64url(@provider.sign(nil, token_input))}"
    path, delimiter, query = target.partition("?")
    components ||= delimiter.empty? ? BASE_COMPONENTS : BASE_COMPONENTS + ["@query"]
    digest = Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(body.b))
    values = {"@method" => "POST", "@authority" => "shop.example", "@path" => path, "@query" => "?#{query}",
              "signature-key" => "sig=jwt;jwt=\"#{compact}\"", "content-type" => media_type,
              "content-digest" => "sha-256=:#{digest}:"}
    items = components.map(&:inspect)
    params = "(#{items.join(' ')});created=#{created};keyid=\"agent\""
    base = components.map { |name| "#{name.inspect}: #{values.fetch(name)}" }
    base << "\"@signature-params\": #{params}"
    signature = Base64.strict_encode64(signer.sign(nil, base.join("\n")))
    {
      method: "POST", authority: "shop.example", target: target, body: body,
      headers: {"Signature-Key" => values.fetch("signature-key"), "Signature-Input" => "sig=#{params}",
                "Signature" => "sig=:#{signature}:", "Content-Type" => " \t#{media_type}\t",
                "Content-Digest" => " \t#{values.fetch('content-digest')} "}
    }
  end

  def proof(request, verifier: @verifier)
    verifier.send(:verify_post_proof, **request)
  end

  def assert_rejected(code, result)
    assert_instance_of AAuth::Result, result
    assert_equal code, result.error
    refute result.success?
    assert_nil result.agent_id
    assert_nil result.issuer
    refute_respond_to result, :snapshot
    refute_includes result.response_headers.inspect, "test-token"
  end

  def test_valid_private_post_proof_binds_both_fields_without_public_acceptance
    request = signed
    result = proof(request)
    assert_equal ISSUER, result.issuer
    assert_equal AGENT_ID, result.agent_id
    assert_equal BODY.b, result.snapshot.body
    assert_equal OpenSSL::Digest::SHA256.digest(BODY.b), result.body_digest
    assert_equal request.fetch(:target), result.snapshot.target
    assert result.frozen?
    refute_respond_to result, :success?
    assert_includes result.inspect, "replay not checked"
    refute_includes result.inspect, AGENT_ID
    refute_respond_to @verifier, :verify_post_proof
    refute_respond_to @verifier, :verify_post_request
    assert_rejected :unsupported_request, @verifier.verify_request(**request)
  end

  def test_body_fields_are_both_required_in_selected_signature_input
    %w[content-digest content-type].each do |missing|
      result = proof(signed(target: "/orders", components: BASE_COMPONENTS - [missing]))
      assert_rejected :invalid_input, result
      assert_includes result.response_headers.fetch("Signature-Error"), missing
    end
    assert_empty @calls
  end

  def test_signed_content_type_plain_value_is_not_normalized
    request = signed(media_type: "Application/JSON")
    request[:headers]["Content-Type"] = "application/json"
    assert_rejected :invalid_signature, proof(request)
  end

  def test_body_digest_disagreement_fails_before_issuer_access
    request = signed
    request[:body] = BODY.chomp
    assert_rejected :invalid_signature, proof(request)
    assert_empty @calls
  end

  def test_signature_requires_authenticated_confirmation_key
    assert_rejected :invalid_signature, proof(signed(signer: OpenSSL::PKey.generate_key("ED25519")))
  end

  def test_absent_and_explicit_empty_query_have_their_own_valid_coverage
    assert_equal AGENT_ID, proof(signed(target: "/orders")).agent_id
    assert_equal AGENT_ID, proof(signed(target: "/orders?")).agent_id
    assert_rejected :invalid_input, proof(signed(target: "/orders", components: BASE_COMPONENTS + ["@query"]))
  end

  def test_unsigned_challenge_and_partial_header_rejection
    request = signed
    request[:headers] = {"Content-Type" => "application/json"}
    challenge = proof(request)
    assert_rejected :challenge, challenge
    assert_equal "requirement=agent-token", challenge.response_headers.fetch("AAuth-Requirement")
    request[:headers]["Signature"] = "sig=:YWJj:"
    assert_rejected :invalid_signature, proof(request)
    assert_empty @calls
  end

  def test_revocation_remains_part_of_internal_proof
    gate = verifier(revoked: ->(issuer, token_id) { issuer == ISSUER && token_id == "test-token" })
    assert_rejected :revoked_jwt, proof(signed, verifier: gate)
  end
end
