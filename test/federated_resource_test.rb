# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/federated_authorization/resource"
require_relative "../lib/aauth/signer"

class FederatedResourceTest < Minitest::Test
  RESOURCE = "https://orders.example"
  PS = "https://person.example"
  AS = "https://access.example"
  SUBJECT = "directed-member-1"
  READ = "orders:read"
  WRITE = "orders:write"
  Endpoint = AAuth::FederatedAuthorization::Resource

  # Use real Ed25519 HTTP signing with a local fixture credential. No network.
  class FixtureSigner < AAuth::Signer
    private

    def check_token(wire, _public_key)
      [wire, JSON.parse(Base64.urlsafe_decode64(wire.split(".").fetch(1))).fetch("exp"), nil]
    end
  end

  class ReplayStore
    def initialize
      @seen, @mutex = {}, Mutex.new
    end

    def claim(key:, expires_at:)
      @mutex.synchronize do
        return :duplicate if @seen.key?(key)

        @seen[key] = expires_at
        :accepted
      end
    end
  end

  def setup
    @now = 1_797_300_000
    @agent, @resource, @person, @access = Array.new(4) { OpenSSL::PKey.generate_key("ED25519") }
    @retrievals, @observations = [], []
    @status = :active
    @age = 0
    @transport = ->(url) do
      @retrievals << url
      JSON.generate(discovery.fetch(url))
    end
    @handler = Endpoint.new(access_server: AS, **options)
  end

  def test_challenge_targets_access_server_but_preserves_person_server_identity
    result = admit(person_request) { |proof|
      assert_equal :person, proof.credential_kind
      assert_equal [PS, SUBJECT], [proof.issuer, proof.subject]
      Endpoint::Decision.challenge(required_scopes: [READ])
    }
    assert_equal 401, result.status
    refute result.authorized?
    wire = result.response_headers.fetch("AAuth-Requirement").split('"').fetch(1)
    header, claims, signature = wire.split(".")
    assert @resource.verify(nil, Base64.urlsafe_decode64(signature), "#{header}.#{claims}")
    claims = JSON.parse(Base64.urlsafe_decode64(claims))
    assert_equal [RESOURCE, AS, PS, SUBJECT, "person-id", READ],
                 claims.values_at("iss", "aud", "ps", "sub", "presented_jti", "scope")
    refute_includes result.inspect, wire
    assert_equal ["#{PS}/.well-known/aauth-person.json", "#{PS}/jwks"], @retrievals
  end

  def test_access_grant_does_not_authorize_outside_host_policy_and_retains_person_pair
    request = auth_request
    evidence = nil
    denied = admit(request) do |verified|
      evidence = verified
      Endpoint::Decision.deny
    end
    assert_equal 403, denied.status
    refute denied.authorized?
    assert_equal [PS, SUBJECT], [evidence.issuer, evidence.subject]
    assert evidence.frozen?
    assert_equal [{kind: :auth, issuer: AS, jti: "auth-id"}], @observations
    assert_equal ["#{AS}/.well-known/aauth-access.json", "#{AS}/jwks"], @retrievals
    accepted = admit(request)
    assert accepted.authorized?, accepted.error.inspect
    assert_equal [READ], accepted.evidence.scopes
    assert_equal [PS, SUBJECT], [accepted.evidence.issuer, accepted.evidence.subject]
    refute admit(request) { Endpoint::Decision.allow(required_scopes: [WRITE]) }.authorized?
  end

  def test_access_grant_signed_for_other_person_server_never_reaches_policy
    wire = credential(kind: :auth, ps: "https://other-person.example")
    denied = admit(sign(wire)) { flunk "wrong person server must not reach Host policy" }
    assert_equal 401, denied.status
    assert_empty @observations
  end

  def test_grant_with_unpublished_scope_is_rejected_before_policy
    wire = credential(kind: :auth, scopes: "orders:read system:admin")
    denied = admit(sign(wire)) { flunk "unpublished scope must not reach Host policy" }
    refute denied.authorized?
    assert_equal :invalid_scope, denied.error
  end

  def test_nonfederated_grant_is_not_a_federated_grant_and_profiles_do_not_mix
    legacy = AAuth::PSAuthorization::Resource.new(**options)
    legacy_wire = credential(kind: :auth, issuer: PS, dwk: "aauth-person.json", key: @person, kid: "ps")
    rejected = admit(sign(legacy_wire)) { flunk "wrong role must not reach Host policy" }
    assert_equal 401, rejected.status
    assert_empty @retrievals

    rejected = admit(auth_request, handler: legacy) { flunk "v0.7 must not trust a federated grant" }
    assert_equal 401, rejected.status
    assert_empty @retrievals
  end

  def test_json_post_uses_verified_bytes_and_claims_only_once
    body = "{\"order\":\"茶\"}\n"
    request = auth_request(method: "POST", body:)
    calls = 0
    policy = ->(verified) do
      calls += 1
      assert_equal body.b, verified.verified_body
      assert verified.verified_body.frozen?
      Endpoint::Decision.allow(required_scopes: [READ])
    end
    assert admit(request, &policy).authorized?
    assert_equal :replay_detected, admit(request, &policy).error
    assert_equal 1, calls
  end

  def test_freshness_rechecked_and_no_hold_or_poll_authority
    result = admit(auth_request) do
      @status = :revoked
      Endpoint::Decision.allow(required_scopes: [READ])
    end
    assert_equal :revoked_jwt, result.error
    refute result.authorized?

    @status = :active
    @age = 60
    result = admit(auth_request) { flunk "stale observation must not reach policy" }
    assert_equal :revocation_unavailable, result.error
    @age = 0

    result = admit(person_request) { Endpoint::Decision.hold(required_scopes: [READ]) }
    assert_equal :pending_unavailable, result.error
    refute result.response_headers.key?("Location")
    assert_raises(ArgumentError) do
      Endpoint.new(access_server: AS, **options, pending_store: AAuth::PSAuthorization::MemoryPendingStore.new)
    end
    assert_raises(ArgumentError) { Endpoint.new(access_server: PS, **options) }
    assert_raises(ArgumentError) { Endpoint.new(access_server: RESOURCE, **options) }
  end

  def test_step_up_is_bound_to_verified_prior_grant
    result = admit(auth_request) { Endpoint::Decision.challenge(required_scopes: [WRITE]) }
    assert_equal 401, result.status
    refute result.authorized?
    wire = result.response_headers.fetch("AAuth-Requirement").split('"').fetch(1)
    claims = JSON.parse(Base64.urlsafe_decode64(wire.split(".").fetch(1)))
    assert_equal [AS, PS, SUBJECT, "auth-id", WRITE], claims.values_at("aud", "ps", "sub", "presented_jti", "scope")
  end

  private

  def options
    {
      person_server: PS, resource_id: RESOURCE, request_origin: RESOURCE,
      scope_descriptions: {READ => "Read", WRITE => "Write"}, signing_key: @resource, key_id: "rs",
      revocation: ->(**identity) {
        @observations << identity
        Endpoint::Observation.new(@status, @now - @age, @now + 15)
      },
      post: AAuth::PostProfile.new(replay_store: ReplayStore.new, replay_namespace: "federation-resource-test"),
      transport: @transport, clock: -> { @now }
    }
  end

  def jwk(key, kid)
    x = OpenSSL::ASN1.decode(key.public_to_der).value.last.value
    {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64(x), "kid" => kid}
  end

  def discovery
    {
      "#{PS}/.well-known/aauth-person.json" => {
        "issuer" => PS, "jwks_uri" => "#{PS}/jwks", "person_token_endpoint" => "#{PS}/person", "auth_token_endpoint" => "#{PS}/token"
      },
      "#{AS}/.well-known/aauth-access.json" => {"issuer" => AS, "jwks_uri" => "#{AS}/jwks", "auth_token_endpoint" => "#{AS}/token"},
      "#{PS}/jwks" => {"keys" => [jwk(@person, "ps")]},
      "#{AS}/jwks" => {"keys" => [jwk(@access, "as")]}
    }
  end

  def b64(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

  def credential(kind:, issuer: AS, ps: PS, dwk: "aauth-access.json", key: @access, kid: "as", scopes: READ)
    if kind == :person
      issuer, dwk, key, kid = PS, "aauth-person.json", @person, "ps"
    end
    header = {"typ" => "aa-#{kind}+jwt", "alg" => "Ed25519", "kid" => kid}
    body = {
      "iss" => issuer, "aud" => RESOURCE, "sub" => SUBJECT, "dwk" => dwk, "jti" => "#{kind}-id",
      "iat" => @now - 1, "exp" => @now + 100, "cnf" => {"jwk" => jwk(@agent, "agent")}
    }
    body.merge!("ps" => ps, "scope" => scopes) if kind == :auth
    input = [header, body].map { |value| b64(JSON.generate(value)) }.join(".")
    "#{input}.#{b64(key.sign(nil, input))}"
  end

  def person_request = sign(credential(kind: :person))
  def auth_request(method: "GET", body: nil) = sign(credential(kind: :auth), method:, body:)

  def sign(wire, method: "GET", body: nil)
    signer = FixtureSigner.new(authority: "orders.example", private_key: @agent, agent_token: wire, clock: -> { @now })
    signer.sign_request(method:, target: "/orders?limit=2", body:)
  end

  def admit(request, handler: @handler, &policy)
    policy ||= ->(_) { Endpoint::Decision.allow(required_scopes: [READ]) }
    handler.admit_request(method: request.method, authority: request.authority, target: request.target,
                          headers: request.headers, body: request.body, policy:)
  end
end
