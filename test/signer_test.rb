# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require "pp"
require_relative "../lib/aauth"
require_relative "support/post_fixture"

class SignerTest < Minitest::Test
  include PostFixture

  class Store
    def initialize = @seen = {}

    def claim(key:, expires_at:)
      return :duplicate if @seen.key?(key)

      @seen[key] = expires_at
      :accepted
    end
  end

  def token(**options)
    field = signed(**options).fetch(:headers).fetch("Signature-Key")
    field.delete_prefix('sig=jwt;jwt="').delete_suffix('"')
  end

  def signer(credential: token, key: @agent, clock: -> { @now }, authority: "SHOP.EXAMPLE:443")
    AAuth::Signer.new(authority: authority, private_key: key, agent_token: credential, clock: clock)
  end

  def input(request)
    { method: request.method, authority: request.authority, target: request.target,
      headers: request.headers, body: request.body }
  end

  def assert_error(code)
    error = assert_raises(AAuth::Signer::Error) { yield }
    assert_equal code, error.code
    assert_equal code.to_s, error.message
    assert_nil error.cause
  end

  def test_get_uses_canonical_authority_and_retains_exact_target_and_token
    compact = token
    sender = signer(credential: compact)
    ["/prices/%74ea", "/prices?", "/prices?a=1&a=%E8%8c%B6"].each do |target|
      request = sender.sign_request(method: "GET", target: target)
      assert_equal "shop.example", request.authority
      assert_equal target, request.target
      assert_nil request.body
      assert_equal "sig=jwt;jwt=\"#{compact}\"", request.headers.fetch("signature-key")
      assert_equal target.include?("?"), request.headers.fetch("signature-input").include?('"@query"')
      refute_match(/;alg=|;keyid=/, request.headers.fetch("signature-input"))
      assert_equal AGENT_ID, @verifier.verify_request(**input(request)).agent_id
    end
  end

  def test_post_uses_immutable_exact_body_and_distinct_nonce
    post = AAuth::PostProfile.new(replay_store: Store.new, replay_namespace: "signer-test")
    receiver = verifier(post: post)
    sender = signer
    body = +BODY
    target = +"/orders?x=one&x=%e8%8c%b6"
    first = sender.sign_request(method: "POST", target: target, body: body)
    second = sender.sign_request(method: "POST", target: target, body: body)
    body.clear
    target.clear
    assert_equal BODY.b, first.body
    assert_equal "/orders?x=one&x=%e8%8c%b6", first.target
    [first, first.method, first.authority, first.target, first.headers, first.body, *first.headers.keys,
     *first.headers.values].each { |value| assert_predicate value, :frozen? }
    assert_match(/;nonce="[0-9a-f]{32}"\z/, first.headers.fetch("signature-input"))
    refute_equal first.headers.fetch("signature-input"), second.headers.fetch("signature-input")
    [first, second].each do |request|
      verified = receiver.verify_post_request(**input(request))
      assert_equal AGENT_ID, verified.agent_id
      assert_equal BODY.b, verified.verified_body
    end
    assert_equal :replay_detected, receiver.verify_post_request(**input(first)).error
  end

  def test_post_without_query_preserves_digest_and_verified_bytes
    receiver = verifier(post: AAuth::PostProfile.new(replay_store: Store.new, replay_namespace: "no-query-test"))
    request = signer.sign_request(method: "POST", target: "/orders", body: BODY)
    refute_includes request.headers.fetch("signature-input"), '"@query"'
    outcome = receiver.verify_post_request(**input(request))
    assert outcome.success?, outcome.error.to_s
    assert_equal AGENT_ID, outcome.agent_id
    assert_equal BODY.b, outcome.verified_body
  end

  def test_rejects_outside_profile
    assert_error(:invalid_authority) { signer(authority: "https://shop.example") }
    public_key = OpenSSL::PKey.read(@agent.public_to_der)
    assert_error(:invalid_private_key) { signer(key: public_key) }
    assert_error(:key_mismatch) { signer(key: OpenSSL::PKey.generate_key("ED25519")) }
    assert_error(:invalid_agent_token) { signer(credential: "a.a.a") }
    assert_error(:invalid_agent_token) { signer(credential: "x" * 8193) }
    sender = signer
    assert_error(:unsupported_method) { sender.sign_request(method: "PUT", target: "/") }
    %w[//other.example/a /a#fragment /a?x=%QQ https://shop.example/].each do |target|
      assert_error(:invalid_target) { sender.sign_request(method: "GET", target: target) }
    end
    assert_error(:invalid_body) { sender.sign_request(method: "GET", target: "/", body: "{}") }
    assert_error(:invalid_body) { sender.sign_request(method: "POST", target: "/", body: "") }
    assert_error(:payload_too_large) { sender.sign_request(method: "POST", target: "/", body: "x" * 65_537) }
  end

  def test_expiry_and_snapshot_after_signing
    compact = token(token_expires: NOW + 1)
    times = [NOW, NOW, NOW + 1]
    sender = signer(credential: compact, clock: -> { times.shift })
    assert_error(:agent_token_expired) { sender.sign_request(method: "GET", target: "/") }
    assert_error(:invalid_clock) { signer(clock: false) }
    assert_error(:invalid_clock) { signer(clock: -> { Float::NAN }) }
    assert_error(:invalid_clock) { signer(clock: -> { raise "not for logs" }) }
  end

  def test_no_implicit_serialization
    sender = signer
    request = sender.sign_request(method: "POST", target: "/secret-target", body: BODY)
    [sender, request].each do |value|
      refute_includes value.inspect, "sig=jwt"
      refute_includes PP.pp(value, +""), "secret-target"
      assert_raises(TypeError) { JSON.generate(value) }
      assert_raises(TypeError) { Marshal.dump(value) }
      assert_raises(TypeError) { YAML.dump(value) }
      assert_raises(TypeError) { value.as_json }
    end
  end
end
