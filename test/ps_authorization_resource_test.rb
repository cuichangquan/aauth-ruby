# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require_relative "../lib/aauth/ps_authorization/resource"
require_relative "../lib/aauth/signer"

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

  class FixtureAuthSigner < AAuth::Signer
    private

    def check_token(compact, _key)
      [compact, JSON.parse(Base64.urlsafe_decode64(compact.split(".").fetch(1))).fetch("exp"), nil]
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
    @policy_allowed = true
    @pending_store = AAuth::PSAuthorization::MemoryPendingStore.new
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
      clock: -> { @at }, pending_store: @pending_store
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

  def test_held_invocation_returns_same_locationless_202_without_second_execution
    held = verify("initial_resource") { Resource::Decision.hold(required_scopes: ["orders:read"]) }
    assert_equal 202, held.status
    calls = 0
    host = ->(original) do
      calls += 1
      assert_equal "/orders?limit=2", original.target
      Resource::PendingReceipt.new(status: 202, headers: {"content-type" => "application/json"},
                                   body: '{"job":"queued"}')
    end
    first = poll(held, &host)
    @at += 301 # After held challenge expiry, before the completion grant expires.
    second = poll(held, &host)
    assert_equal [202, 202], [first.status, second.status]
    refute first.response_headers.key?("Location")
    assert_equal '{"job":"queued"}'.b, second.body
    assert_equal 1, calls

    @policy_allowed = false
    blocked = poll(held, &host)
    assert_equal :forbidden, blocked.error
    assert_nil blocked.body
    @policy_allowed = true
    @status = :revoked
    revoked = poll(held, &host)
    assert_equal :revoked_jwt, revoked.error
    assert_nil revoked.body
    assert_equal 1, calls
  end

  def test_concurrent_polls_return_pending_until_result_is_saved
    held = verify("initial_resource") { Resource::Decision.hold(required_scopes: ["orders:read"]) }
    entered = Queue.new
    release = Queue.new
    host = ->(_original) do
      entered << true
      release.pop
      Resource::PendingReceipt.new(status: 200, headers: {}, body: "one result")
    end
    first = Thread.new { poll(held, &host) }
    entered.pop(timeout: 2) or flunk "valid poll did not reach invocation"
    overlapping = poll(held) { flunk "same held invocation dispatched twice" }
    assert_equal 202, overlapping.status
    assert_equal held.response_headers.fetch("Location"), overlapping.response_headers.fetch("Location")
    distinct = poll(held, auth_token: independently_issued_grant) { flunk "one hold cannot dispatch against another valid grant" }
    assert_equal 410, distinct.status
    assert_nil distinct.body
    release << true
    assert_equal "one result", first.value.body
    assert_equal "one result", poll(held) { flunk "stored result re-executed" }.body
  ensure
    release << true if first&.alive?
    first&.join(2)
  end

  def test_unknown_host_outcome_is_retained_and_never_redispatched
    held = verify("initial_resource") { Resource::Decision.hold(required_scopes: ["orders:read"]) }
    executions = 0
    result = poll(held) do
      executions += 1
      raise IOError, "mock transaction result was not available"
    end
    assert_equal :outcome_unknown, result.error
    assert_equal 409, result.status
    again = poll(held) { flunk "uncertain outcome must never be dispatched again" }
    assert_equal :outcome_unknown, again.error
    assert_equal 1, executions
  end

  def test_private_storage_codec_roundtrips_in_a_fresh_ruby_process
    held = verify("initial_resource") { Resource::Decision.hold(required_scopes: ["orders:read"]) }
    handle = held.response_headers.fetch("Location").delete_prefix("/pending/")
    invocation = @pending_store.read(handle:, now: @at)
    receipt = Resource::PendingReceipt.new(status: 202, headers: {"content-type" => "application/json"}, body: "茶")
    data = {"request" => invocation.to_storage, "result" => receipt.to_storage}
    code = <<~RUBY
      require "json"
      require "./lib/aauth/ps_authorization/resource"
      data = JSON.parse(STDIN.read)
      request = AAuth::PSAuthorization::PendingInvocation.from_storage(data.fetch("request"))
      result = AAuth::PSAuthorization::Resource::PendingReceipt.from_storage(data.fetch("result"))
      print JSON.generate("request" => request.to_storage, "result" => result.to_storage)
    RUBY
    stdout, _stderr, status = Open3.capture3(RbConfig.ruby, "-e", code, stdin_data: JSON.generate(data),
                                            chdir: File.expand_path("..", __dir__))
    assert status.success?
    assert_equal data, JSON.parse(stdout)
    assert_raises(TypeError) { JSON.generate(invocation) }
    assert_raises(ArgumentError) { AAuth::PSAuthorization::PendingInvocation.from_storage(data["request"].merge("target" => "https://external.example/")) }
  end

  def test_unavailable_result_storage_does_not_remove_execution_claim
    held = verify("initial_resource") { Resource::Decision.hold(required_scopes: ["orders:read"]) }
    calls = 0
    @pending_store.define_singleton_method(:complete) { |**| :unavailable }
    result = poll(held) do
      calls += 1
      Resource::PendingReceipt.new(status: 200, headers: {}, body: "would be stored")
    end
    assert_equal :outcome_unknown, result.error
    assert_equal 202, poll(held) { flunk "uncertain completion cannot release the claim" }.status
    assert_equal 1, calls
  end

  def test_retained_receipt_body_limit_matches_agent_transport_bound
    largest = "x" * 16_384
    receipt = Resource::PendingReceipt.new(status: 200, headers: {}, body: largest)
    assert_equal largest.bytesize, receipt.body.bytesize
    assert_raises(ArgumentError) { Resource::PendingReceipt.new(status: 200, headers: {}, body: largest + "x") }
    assert_raises(ArgumentError) { Resource::PendingReceipt.new(status: 429, headers: {}, body: "") }
  end

  private

  def poll(initial, auth_token: fixture_grant, &host)
    path = initial.response_headers.fetch("Location")
    signer = FixtureAuthSigner.new(authority: "resource.example", private_key: fixture_key("agent"),
                                   agent_token: auth_token, clock: -> { @at })
    signed = signer.sign_request(method: "GET", target: path)
    @handler.poll_pending(authority: signed.authority, target: signed.target, headers: signed.headers,
                          policy: ->(_) {
                            @policy_allowed ? Resource::Decision.allow(required_scopes: ["orders:read"]) :
                              Resource::Decision.deny
                          }, invoke: host)
  end

  def fixture_grant = @fixture.fetch("auth_response").fetch("body").fetch("auth_token")

  def independently_issued_grant
    header, payload = fixture_grant.split(".")
    claims = JSON.parse(Base64.urlsafe_decode64(payload))
    claims["jti"] = "second-ordinary-grant"
    input = header + "." + Base64.urlsafe_encode64(JSON.generate(claims), padding: false)
    input + "." + Base64.urlsafe_encode64(fixture_key("ps").sign(nil, input), padding: false)
  end

  def fixture_key(role)
    seed = OpenSSL::Digest::SHA256.digest("aauth-draft-00-ps-authorization-public-test-fixture:#{role}")
    pkcs8 = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Integer.new(0), OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
      OpenSSL::ASN1::OctetString.new(OpenSSL::ASN1::OctetString.new(seed).to_der)
    ])
    OpenSSL::PKey.read(pkcs8.to_der)
  end

  def verify(name, &policy)
    request = @fixture.fetch("requests").find { |candidate| candidate.fetch("name") == name }
    @handler.admit_request(method: request.fetch("method"), authority: request.fetch("authority"),
                           target: request.fetch("target"), headers: request.fetch("headers"),
                           body: request["body_base64"] && Base64.strict_decode64(request["body_base64"]), policy:)
  end
end
