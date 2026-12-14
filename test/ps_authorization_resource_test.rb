# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/ps_authorization/resource"

class PSAuthorizationResourceTest < Minitest::Test
  Resource = AAuth::PSAuthorization::Resource
  Token = AAuth::PSAuthorization.const_get(:Token, false)
  FIXTURE = File.expand_path("../research/ps_authorization_wire/ps_authorization.json", __dir__)
  class ClaimStore
    attr_reader :claims

    def initialize
      @claims = {}
    end

    def claim(key:, expires_at:)
      return :duplicate if @claims.key?(key)

      @claims[key] = expires_at
      :accepted
    end
  end

  def setup
    @fixture = JSON.parse(File.read(FIXTURE))
    @at = @fixture.fetch("now")
    @ps, @resource, @subject = @fixture.fetch("expected").values_at("issuer", "audience", "subject")
    @key = OpenSSL::PKey.generate_key("ED25519")
    @store = ClaimStore.new
    @status = :active
    @observation_age = 1
    @seen = []
    @handler = Resource.new(
      resource_id: @resource, request_origin: @resource, person_server: @ps,
      scope_descriptions: {"orders:read" => "Read your own orders", "orders:write" => "Update your orders"},
      signing_key: @key, key_id: "resource-local",
      revocation: ->(**identity) {
        @seen << identity
        Resource::Observation.new(@status, @at - @observation_age, @at + 10)
      },
      post: AAuth::PostProfile.new(replay_store: @store, replay_namespace: "ps-test"),
      transport: ->(url) { JSON.generate(@fixture.fetch("discovery").fetch(url)) },
      clock: -> { @at }
    )
  end

  def test_person_proof_may_request_authorization_but_cannot_grant_it
    response = verify("initial_resource") { Resource::Decision.allow(required_scopes: ["orders:read"]) }
    assert_equal 403, response.status
    assert_nil response.evidence

    response = verify("initial_resource") { Resource::Decision.challenge(required_scopes: ["orders:read"]) }
    assert_equal :auth_token_required, response.error
    assert_equal 401, response.status
    assert_equal "no-store", response.response_headers.fetch("Cache-Control")
    wire = response.response_headers.fetch("AAuth-Requirement").split('"').fetch(1)
    x = OpenSSL::ASN1.decode(@key.public_to_der).value.last.value
    jwk = {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519",
           "x" => Base64.urlsafe_encode64(x, padding: false), "kid" => "resource-local"}
    proof = Token.verify(wire, kind: :resource, issuer: @resource, audience: @ps,
                        resolver: ->(*) { jwk }, clock: -> { @at })
    assert_equal @subject, proof.subject
    assert_equal "person-fixture-01", proof.presented_jti
    assert_equal ["orders:read"], proof.scopes
    assert_equal @ps, proof.ps
    refute_includes response.inspect, wire
  end

  def test_verified_get_and_exact_post_body_and_one_post_policy_call
    assert verify("authorized_get") { Resource::Decision.allow(required_scopes: ["orders:read"]) }.authorized?
    calls = 0
    policy = ->(context) do
      calls += 1
      assert_equal :auth, context.credential_kind
      assert_equal @subject, context.subject
      assert_equal "{\"query\":\"紅茶\"}\n".b, context.verified_body
      assert context.verified_body.frozen?
      Resource::Decision.allow(required_scopes: ["orders:read"])
    end
    result = verify("authorized_post", &policy)
    assert result.authorized?, result.error.inspect
    assert_equal 1, @store.claims.size
    replay = verify("authorized_post", &policy)
    assert_equal :replay_detected, replay.error
    assert_equal "error=invalid_signature", replay.response_headers.fetch("Signature-Error")
    assert_equal 1, calls
  end

  def test_step_up_binds_to_the_actual_auth_token_and_does_not_dispatch
    result = verify("authorized_get") { Resource::Decision.challenge(required_scopes: ["orders:write"]) }
    assert_equal :auth_token_required, result.error
    refute result.authorized?
    challenge = result.response_headers.fetch("AAuth-Requirement").split('"').fetch(1)
    # This assertion inspects a freshly issued synthetic JWT. The Person path
    # above independently verifies the same issuance routine's signature.
    payload = JSON.parse(Base64.urlsafe_decode64(challenge.split(".").fetch(1)))
    assert_equal "grant-fixture-01", payload.fetch("presented_jti")
    assert_equal "orders:write", payload.fetch("scope")
    assert_equal @ps, payload.fetch("aud")
  end

  def test_grant_without_required_scope_cannot_produce_allow
    result = verify("authorized_get") { Resource::Decision.allow(required_scopes: ["orders:write"]) }
    assert_equal :forbidden, result.error
    refute result.authorized?
  end

  def test_revocation_is_rechecked_after_host_policy_and_stale_evidence_never_reaches_policy
    result = verify("authorized_get") do
      @status = :revoked
      Resource::Decision.allow(required_scopes: ["orders:read"])
    end
    assert_equal :revoked_jwt, result.error
    refute result.authorized?
    assert_equal 2, @seen.size

    @status = :active
    @observation_age = 45
    result = verify("authorized_get") { flunk "stale status must not invoke Host policy" }
    assert_equal :revocation_unavailable, result.error
    refute result.authorized?
  end

  def test_signed_request_can_expire_during_host_policy
    result = verify("authorized_get") do
      @at += 90
      Resource::Decision.allow(required_scopes: ["orders:read"])
    end
    refute result.authorized?
    assert_equal 401, result.status
  end

  private

  def verify(name, &policy)
    request = @fixture.fetch("requests").find { |candidate| candidate.fetch("name") == name }
    @handler.admit_request(method: request.fetch("method"), authority: request.fetch("authority"),
                           target: request.fetch("target"), headers: request.fetch("headers"),
                           body: request["body_base64"] && Base64.strict_decode64(request["body_base64"]), policy:)
  end
end
