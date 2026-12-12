# frozen_string_literal: true

require "minitest/autorun"
require "pp"
require "yaml"
require_relative "../lib/aauth"
require_relative "support/post_fixture"

class PostApiTest < Minitest::Test
  include PostFixture

  class TestStore
    attr_reader :claims

    def initialize(verdict: nil)
      @verdict = verdict
      @claims = {}
    end

    def claim(key:, expires_at:)
      return @verdict if @verdict
      return :duplicate if @claims.key?(key)

      @claims[key] = expires_at
      :accepted
    end
  end

  def profile(store = TestStore.new, **options)
    AAuth::PostProfile.new(replay_store: store, replay_namespace: "test-shop-v1", **options)
  end

  def reject_post(code, result)
    assert_instance_of AAuth::PostResult, result
    refute result.success?
    assert_equal code, result.error
    assert_nil result.issuer
    assert_nil result.agent_id
    assert_nil result.content_type
    assert_nil result.verified_body
    assert result.frozen?
    assert result.response_headers.frozen?
  end

  def test_default_off_and_get_entry_never_admits_post
    assert_equal :post_disabled, @verifier.verify_post_request(**signed).error
    configured = verifier(post: profile)
    assert_equal :unsupported_request, configured.verify_request(**signed).error
    get = configured.verify_request(method: "GET", authority: "shop.example", target: "/tea", headers: {})
    assert_instance_of AAuth::Result, get
    assert_equal :challenge, get.error
    assert_empty @calls
  end

  def test_configured_request_returns_only_verified_snapshot_after_atomic_claim
    request = signed(body: +BODY)
    configured = verifier(post: profile)
    result = configured.verify_post_request(**request)
    assert_instance_of AAuth::PostResult, result
    assert result.success?
    assert_nil result.error
    assert_equal ISSUER, result.issuer
    assert_equal AGENT_ID, result.agent_id
    assert_equal "application/json", result.content_type
    assert_equal BODY.b, result.verified_body
    assert_equal Encoding::BINARY, result.verified_body.encoding
    original = request[:body]
    refute_same original, result.verified_body
    original.clear
    assert_equal BODY.b, result.verified_body
    assert [result, result.issuer, result.agent_id, result.verified_body,
            result.response_headers, result.content_type].all?(&:frozen?)
    refute_respond_to result, :to_h
    refute_respond_to result, :deconstruct
    refute_includes result.inspect, AGENT_ID
    refute_includes PP.pp(result, +""), "quantity"
    assert_raises(TypeError) { YAML.dump(result) }
    assert_raises(TypeError) { Marshal.dump(result) }
    assert_raises(TypeError) { result.as_json }
    assert_raises(TypeError) { result.to_json }
  end

  def test_public_failure_mapping_hides_identity_and_body
    request = signed
    configured = verifier(post: profile)
    assert configured.verify_post_request(**request).success?
    replay = configured.verify_post_request(**request)
    reject_post :replay_detected, replay
    assert_equal({"Signature-Error" => "error=invalid_signature"}, replay.response_headers)
    unavailable = verifier(post: profile(TestStore.new(verdict: :unavailable))).verify_post_request(**request)
    reject_post :replay_unavailable, unavailable
    assert_empty unavailable.response_headers
    mismatch = configured.verify_post_request(**request.merge(body: BODY.chomp))
    reject_post :invalid_signature, mismatch
  end

  def test_untrusted_issuer_has_local_diagnostic_and_registered_wire_error
    store = TestStore.new
    configured = AAuth::Verifier.new(trusted_issuers: ["https://other.example"], post: profile(store),
                                     clock: -> { @now }, transport: ->(_url) { flunk("unexpected issuer IO") })
    outcome = configured.verify_post_request(**signed)
    reject_post :invalid_issuer, outcome
    assert_equal({"Signature-Error" => "error=invalid_jwt"}, outcome.response_headers)
    assert_empty store.claims
  end

  def test_discovery_issuer_errors_keep_distinct_local_and_wire_codes
    {
      issuer_missing: {"jwks_uri" => "#{ISSUER}/keys"},
      issuer_mismatch: {"issuer" => "https://other.example", "jwks_uri" => "#{ISSUER}/keys"}
    }.each do |code, metadata|
      store = TestStore.new
      urls = []
      configured = AAuth::Verifier.new(trusted_issuers: [ISSUER], post: profile(store),
                                       clock: -> { @now }, transport: ->(url) { urls << url; JSON.generate(metadata) })
      outcome = configured.verify_post_request(**signed)
      reject_post code, outcome
      assert_equal({"Signature-Error" => "error=#{code}"}, outcome.response_headers)
      assert_equal ["#{ISSUER}/.well-known/aauth-agent.json"], urls
      assert_empty store.claims
    end
  end

  def test_unsigned_valid_admission_returns_challenge_but_never_reserves
    store = TestStore.new
    configured = verifier(post: profile(store))
    outcome = configured.verify_post_request(method: "POST", authority: "shop.example", target: "/orders",
                                             body: BODY, headers: {"Content-Type" => "application/json"})
    reject_post :challenge, outcome
    assert_equal({"AAuth-Requirement" => "requirement=agent-token"}, outcome.response_headers)
    assert_empty store.claims
    assert_empty @calls
  end

  def test_configuration_validates_limits_and_store_up_front
    assert_raises(ArgumentError) { verifier(post: false) }
    assert_raises(ArgumentError) { profile(Object.new) }
    assert_raises(ArgumentError) { profile(max_body_bytes: 0) }
    assert_raises(ArgumentError) { profile(max_body_bytes: 1_048_577) }
    configured = verifier(post: profile(max_body_bytes: 2))
    cap = configured.verify_post_request(**signed)
    reject_post :payload_too_large, cap
    assert_empty @calls
  end
end
