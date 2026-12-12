# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"

class VerifierTest < Minitest::Test
  FIXTURE = JSON.parse(File.read(File.expand_path("../research/phase1/fixtures.json", __dir__)))
  ISSUER = FIXTURE.fetch("issuer")
  NOW = FIXTURE.fetch("now")
  KEY_URI = "#{ISSUER}/keys"
  DISCOVERY_URI = "#{ISSUER}/.well-known/aauth-agent.json"

  def setup
    @now = NOW
    @calls = []
    @transport = ->(url) do
      @calls << url
      case url
      when DISCOVERY_URI then JSON.generate("issuer" => ISSUER, "jwks_uri" => KEY_URI)
      when KEY_URI then JSON.generate(FIXTURE.fetch("jwks"))
      else flunk("unexpected transport URL")
      end
    end
    @verifier = verifier
  end

  def verifier(**extra)
    AAuth::Verifier.new(trusted_issuers: [ISSUER], clock: -> { @now }, transport: @transport, **extra)
  end

  def fixture(index = 0, target: nil, headers: nil, **rest)
    request = FIXTURE.fetch("requests").fetch(index)
    {
      method: request.fetch("method"), authority: request.fetch("authority"),
      target: target || request.fetch("path") + request.fetch("query"),
      headers: headers || request.fetch("headers")
    }.merge(rest)
  end

  def check_error(result, expected)
    refute result.success?
    assert_equal expected, result.error
    assert_nil result.issuer
    assert_nil result.agent_id
    refute_match(/eyJ/, result.response_headers.to_s)
  end

  def test_all_four_independent_python_fixtures_through_public_api
    4.times do |i|
      result = @verifier.verify_request(**fixture(i))
      assert result.success?, result.error.to_s
      assert_equal ISSUER, result.issuer
      assert_equal FIXTURE.fetch("agent_id"), result.agent_id
      assert_empty result.response_headers
    end
    assert_equal [DISCOVERY_URI, KEY_URI], @calls
  end

  def test_changed_and_resigned_quantity
    target = fixture(1).fetch(:target)
    check_error @verifier.verify_request(**fixture(target: target)), :invalid_signature
    assert @verifier.verify_request(**fixture(1)).success?
  end

  def test_query_order_and_percent_encoding_are_not_normalized
    original = fixture(3).fetch(:target)
    updated = original.sub("tag=first&tag=second", "tag=second&tag=first")
    refute_equal original, updated
    check_error @verifier.verify_request(**fixture(3, target: updated)), :invalid_signature
    check_error @verifier.verify_request(**fixture(2, target: fixture.fetch(:target))), :invalid_input
    check_error @verifier.verify_request(**fixture(2, target: "#{fixture(2).fetch(:target)}?")), :invalid_input
  end

  def test_distinguishes_challenge_partial_and_unsupported_request_without_io
    challenge = @verifier.verify_request(**fixture(headers: {}))
    check_error challenge, :challenge
    assert_equal({"AAuth-Requirement" => "requirement=agent-token"}, challenge.response_headers)
    check_error @verifier.verify_request(**fixture(headers: {"Signature" => "sig=:YWJj:"})), :invalid_signature
    check_error @verifier.verify_request(**fixture(method: "POST")), :unsupported_request
    check_error @verifier.verify_request(**fixture(body: "nonempty")), :unsupported_request
    check_error @verifier.verify_request(**fixture(target: "/prices#fragment")), :unsupported_request
    assert_empty @calls
  end

  def test_case_insensitive_headers_and_exact_authority
    headers = fixture.fetch(:headers).transform_keys(&:upcase)
    assert @verifier.verify_request(**fixture(headers: headers)).success?
    check_error @verifier.verify_request(**fixture(authority: "other.example")), :invalid_signature
  end

  def test_freshness_bounds_are_inclusive_and_fail_before_discovery
    [-60, 60].each do |offset|
      @now = NOW + offset
      assert @verifier.verify_request(**fixture).success?
    end
    @calls.clear
    @now = NOW - 61
    check_error verifier.verify_request(**fixture), :clock_skew
    @now = NOW + 61
    check_error verifier.verify_request(**fixture), :invalid_signature
    assert_empty @calls
  end

  def test_selects_the_bound_label_not_first_signature
    headers = fixture.fetch(:headers).dup
    %w[signature-input signature].each do |field|
      other = fixture(1).fetch(:headers).fetch(field).sub(/\Asig=/, "other=")
      headers[field] = "#{other}, #{headers.fetch(field)}"
    end
    assert @verifier.verify_request(**fixture(headers: headers)).success?
  end

  def test_ambiguous_labels_and_case_folded_duplicate_headers_fail_closed
    fields = fixture.fetch(:headers)
    %w[signature-key signature-input signature].each do |field|
      value = fields.fetch(field)
      check_error @verifier.verify_request(**fixture(headers: fields.merge(field => "#{value}, #{value}"))),
                  :invalid_input
    end
    check_error @verifier.verify_request(**fixture(headers: fields.merge("Signature" => fields.fetch("signature")))),
                :invalid_input
    assert_empty @calls
  end

  def test_discovery_failure_does_not_release_identity
    @transport = ->(_url) { raise AAuth::IssuerKeys::Unavailable }
    check_error verifier.verify_request(**fixture), :key_unavailable
  end

  def test_untrusted_issuer_never_invokes_transport
    verifier = AAuth::Verifier.new(trusted_issuers: ["https://other.example"], transport: @transport, clock: -> { @now })
    outcome = verifier.verify_request(**fixture)
    check_error outcome, :invalid_issuer
    assert_equal({"Signature-Error" => "error=invalid_issuer"}, outcome.response_headers)
    refute_respond_to outcome, :verified_body
    assert_empty @calls
  end

  def test_rechecks_freshness_after_slow_discovery
    original = @transport
    @transport = ->(url) do
      result = original.call(url)
      @now += 61 if url == KEY_URI
      result
    end
    check_error verifier.verify_request(**fixture), :invalid_signature
  end

  def test_known_revocation_preserves_no_identity_and_exposes_no_token
    seen = []
    verifier = verifier(revoked: ->(issuer, jti) { seen << [issuer, jti]; true })
    check_error verifier.verify_request(**fixture), :revoked_jwt
    assert_equal ISSUER, seen.fetch(0).fetch(0)
    refute_empty seen.fetch(0).fetch(1)
  end

  def test_signed_expiration_and_strict_token_boundary
    @now = NOW
    request, transport, token_exp = freshly_signed(NOW, NOW + 5, NOW + 20)
    @transport = transport
    v = verifier
    assert v.verify_request(**request).success?
    @now += 5
    check_error v.verify_request(**request), :invalid_signature

    @now = NOW
    request, transport, token_exp = freshly_signed(NOW, NOW + 20, NOW + 5)
    @transport = transport
    @now = token_exp
    check_error verifier.verify_request(**request), :expired_jwt
  end

  def test_token_alg_type_and_duplicate_claims_reject_before_discovery
    request, = freshly_signed(NOW, NOW + 20, NOW + 5, token_type: "JWT")
    check_error @verifier.verify_request(**request), :invalid_jwt
    request, = freshly_signed(NOW, NOW + 20, NOW + 5, algorithm: "EdDSA")
    check_error @verifier.verify_request(**request), :unsupported_algorithm
    request, = freshly_signed(NOW, NOW + 20, NOW + 5, duplicate_claim: true)
    check_error @verifier.verify_request(**request), :invalid_jwt
    assert_empty @calls
  end

  def test_optional_token_start_time_accepts_numeric_boundary
    @now = NOW + 0.5
    request, @transport = freshly_signed(NOW, NOW + 20, NOW + 10, extra_claims: {"nbf" => @now})
    assert verifier.verify_request(**request).success?
  end

  def test_token_constraints_fail_closed_before_discovery
    [
      {"nbf" => NOW + 0.5}, {"nbf" => nil}, {"nbf" => "not-a-numeric-date"},
      {"nbf" => NOW + 20}, {"aud" => "https://other.example"}, {"aud" => nil}
    ].each do |claims|
      request, = freshly_signed(NOW, NOW + 20, NOW + 20, extra_claims: claims)
      check_error @verifier.verify_request(**request), :invalid_jwt
    end
    assert_empty @calls
  end

  def test_unsupported_scheme_response_is_independent_of_signature_algorithm
    headers = fixture.fetch(:headers).merge("signature-key" => "sig=jwks",
                                            "signature" => "sig=:YWJj:")
    result = @verifier.verify_request(**fixture(headers: headers))
    check_error result, :unsupported_scheme
    assert_equal "jwt", result.response_headers.fetch("Accept-Signature-Scheme")
    assert_empty @calls
  end

  def test_optional_signature_metadata_uses_structured_field_strings
    request, @transport = freshly_signed(NOW, NOW + 20, NOW + 10,
                                         extra_params: ';nonce="request-1";tag="price-lookup"')
    assert verifier.verify_request(**request).success?

    request, = freshly_signed(NOW, NOW + 20, NOW + 10, extra_params: ';nonce=123')
    check_error @verifier.verify_request(**request), :invalid_input
  end

  def test_http_key_must_match_verified_token_confirmation
    request, @transport = freshly_signed(NOW, NOW + 20, NOW + 5, different_signer: true)
    check_error verifier.verify_request(**request), :invalid_signature
  end

  def test_same_kid_key_rotation_retries_after_one_minute
    request_old, transport_old = freshly_signed(NOW, NOW + 120, NOW + 120)
    request_new, transport_new = freshly_signed(NOW, NOW + 120, NOW + 120)
    tick = 0
    @transport = ->(url) do
      @calls << url
      (tick.zero? ? transport_old : transport_new).call(url)
    end
    v = verifier(monotonic_clock: -> { tick })
    assert v.verify_request(**request_old).success?
    tick = 59
    check_error v.verify_request(**request_new), :invalid_jwt
    assert_equal 1, @calls.count(KEY_URI)
    tick = 60
    assert v.verify_request(**request_new).success?
    assert_equal 2, @calls.count(KEY_URI)
  end

  def test_unknown_kid_and_issuer_metadata_errors
    @transport = ->(url) { JSON.generate(url == DISCOVERY_URI ? {"issuer" => ISSUER, "jwks_uri" => KEY_URI} : {"keys" => []}) }
    check_error verifier.verify_request(**fixture), :unknown_key
    @transport = ->(_url) { "{}" }
    missing = verifier.verify_request(**fixture)
    check_error missing, :issuer_missing
    assert_equal({"Signature-Error" => "error=issuer_missing"}, missing.response_headers)
    refute_respond_to missing, :verified_body
    @transport = ->(_url) { JSON.generate("issuer" => "https://other.example") }
    mismatch = verifier.verify_request(**fixture)
    check_error mismatch, :issuer_mismatch
    assert_equal({"Signature-Error" => "error=issuer_mismatch"}, mismatch.response_headers)
    refute_respond_to mismatch, :verified_body
  end

  private

  def freshly_signed(created, signature_exp, token_exp, token_type: "aa-agent+jwt", algorithm: "Ed25519",
                     duplicate_claim: false, different_signer: false, extra_claims: {}, extra_params: "")
    provider = OpenSSL::PKey.generate_key("ED25519")
    agent = OpenSSL::PKey.generate_key("ED25519")
    jwk = ->(key, kid) do
      spki = OpenSSL::ASN1.decode(key.public_to_der)
      {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "kid" => kid,
       "x" => b64(spki.value.fetch(1).value)}
    end
    protection = b64(JSON.generate("typ" => token_type, "alg" => algorithm, "kid" => "provider"))
    claims = {"iss" => ISSUER, "sub" => "aauth:Tea@provider.example", "jti" => "demo-token",
              "iat" => created, "exp" => token_exp, "dwk" => "aauth-agent.json",
              "cnf" => {"jwk" => jwk.call(agent, "agent")}}
    payload = JSON.generate(claims.merge(extra_claims))
    payload = %({"jti":"duplicate",#{payload.delete_prefix("{")}) if duplicate_claim
    payload = b64(payload)
    signing_input = "#{protection}.#{payload}"
    token = "#{signing_input}.#{b64(provider.sign(nil, signing_input))}"
    signature_key = "sig=jwt;jwt=\"#{token}\""
    params = '("@method" "@authority" "@path" "@query" "signature-key")' +
             ";created=#{created};expires=#{signature_exp};keyid=\"agent\";alg=\"ignored-personal-value\"#{extra_params}"
    base = [
      '"@method": GET', '"@authority": shop.example', '"@path": /tea',
      '"@query": ?', "\"signature-key\": #{signature_key}", "\"@signature-params\": #{params}"
    ].join("\n")
    signer = different_signer ? OpenSSL::PKey.generate_key("ED25519") : agent
    headers = {"Signature-Key" => signature_key, "Signature-Input" => "sig=#{params}",
               "Signature" => "sig=:#{Base64.strict_encode64(signer.sign(nil, base))}:"}
    transport = ->(url) do
      url == DISCOVERY_URI ? JSON.generate("issuer" => ISSUER, "jwks_uri" => KEY_URI) :
        JSON.generate("keys" => [jwk.call(provider, "provider")])
    end
    [{method: "GET", authority: "shop.example", target: "/tea", headers: headers}, transport, token_exp]
  end

  def b64(value) = Base64.urlsafe_encode64(value, padding: false)
end
