# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/federated_authorization/server_wire"

class FederatedServerWireTest < Minitest::Test
  Wire = AAuth::FederatedAuthorization::ServerWire
  PS = "https://person.example"
  AS_AUTHORITY = "access.example"
  KEY_ID = "ps-key"
  BODY = '{"scope":"注文.read"}'
  TARGET = "/token?mode=direct"

  class ReplayStore
    attr_reader :calls
    attr_accessor :after_claim, :outcome

    def initialize
      @claims = {}
      @calls = 0
    end

    def claim(key:, expires_at:)
      @calls += 1
      @after_claim&.call
      return @outcome if @outcome
      return :duplicate if @claims.key?(key)

      @claims[key] = expires_at
      :accepted
    end
  end

  def setup
    @key = OpenSSL::PKey.generate_key("ED25519")
    @store = ReplayStore.new
    @clock = 1_800_000_000
    @lookups = []
  end

  def test_signed_post_passes_exact_frozen_wire_body_and_uses_atomic_store
    body = BODY.dup
    request = signer.sign_request(method: "POST", target: TARGET, body:)
    body.clear
    assert_equal %(sig=jwks_uri;id="#{PS}";dwk="aauth-person.json";kid="#{KEY_ID}"), request.headers["signature-key"]
    assert_includes request.headers["signature-input"], %("@query" "content-digest" "content-type")
    proof = verify(verifier, request)
    assert_equal PS, proof.issuer
    assert_equal "POST", proof.method
    assert_equal TARGET, proof.target
    assert_equal BODY.b, proof.verified_body
    assert_equal KEY_ID, proof.key_id
    assert_equal @clock + 60, proof.expires_at
    assert_predicate proof, :frozen?
    assert_predicate proof.verified_body, :frozen?
    refute_includes proof.inspect, "scope"
    assert_raises(TypeError) { Marshal.dump(proof) }
    assert_equal [[PS, KEY_ID]], @lookups
    assert_equal 1, @store.calls
  end

  def test_signed_get_and_escaped_key_id
    kid = 'ps-"key\\label'
    request = signer(key_id: kid).sign_request(method: "GET", target: "/token/pending/123")
    proof = verify(verifier(key_id: kid), request)
    assert_equal kid, proof.key_id
    assert_equal "GET", proof.method
    assert_nil proof.verified_body
    assert_equal 0, @store.calls
  end

  def test_issuer_must_be_configured_before_lookup
    request = signer(issuer: "https://second-person.example").sign_request(method: "POST", target: TARGET, body: BODY)
    assert_error(:untrusted_person_server) { verify(verifier, request) }
    assert_empty @lookups
    assert_equal 0, @store.calls
  end

  def test_missing_credential_fields_and_wrong_route_authority_do_not_claim
    assert_error(:invalid_signature) do
      verifier.verify_request(method: "POST", authority: AS_AUTHORITY, target: TARGET, headers: {}, body: BODY)
    end
    assert_error(:unsupported_request) do
      verifier.verify_request(method: "POST", authority: "other.example", target: TARGET, headers: {}, body: BODY)
    end
    assert_empty @lookups
    assert_equal 0, @store.calls
  end

  def test_replay_store_error_and_signature_freshness_fail_closed
    request = signer.sign_request(method: "POST", target: TARGET, body: BODY)
    @store.outcome = :unknown
    assert_error(:replay_unavailable) { verify(verifier, request) }
    @store.outcome = :accepted
    @store.after_claim = -> { @clock += 61 }
    assert_error(:invalid_signature) { verify(verifier, request) }
    assert_equal 2, @store.calls
  end

  def test_resolver_error_is_not_exposed
    request = signer.sign_request(method: "GET", target: TARGET)
    error = assert_error(:key_unavailable) do
      verify(verifier(resolver: ->(*) { raise "private lookup detail" }), request)
    end
    refute_includes error.message, "private"
    assert_nil error.cause
  end

  private

  def signer(issuer: PS, key_id: KEY_ID)
    Wire::Signer.new(issuer:, authority: AS_AUTHORITY, private_key: @key, key_id:, clock: -> { @clock })
  end

  def verifier(key_id: KEY_ID, resolver: nil)
    public_key = OpenSSL::ASN1.decode(@key.public_to_der).value.fetch(1).value
    resolver ||= lambda do |issuer, kid|
      @lookups << [issuer, kid]
      {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "kid" => key_id,
       "x" => Base64.urlsafe_encode64(public_key, padding: false)}
    end
    post = AAuth::PostProfile.new(replay_store: @store, replay_namespace: "synthetic-as")
    Wire::Verifier.new(authority: AS_AUTHORITY, trusted_person_servers: [PS], key_resolver: resolver, post:,
                       clock: -> { @clock })
  end

  def verify(receiver, request)
    receiver.verify_request(method: request.method, authority: request.authority, target: request.target,
                            headers: request.headers, body: request.body)
  end

  def assert_error(code)
    error = assert_raises(Wire::Error) { yield }
    assert_equal code, error.code
    error
  end
end
