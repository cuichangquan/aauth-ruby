# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require_relative "../lib/aauth/person_identity/resource"

class PersonIdentityResourceTest < Minitest::Test
  Resource = AAuth::PersonIdentity::Resource
  FIXTURE = File.expand_path("../research/person_identity_wire/person_identity.json", __dir__)
  class ClaimStore
    attr_reader :claimed

    def initialize(outcome: :accepted, &hook)
      @claimed = {}
      @lock = Mutex.new
      @outcome, @hook = outcome, hook
    end

    def claim(key:, expires_at:)
      @lock.synchronize do
        @hook&.call
        return :duplicate if @claimed.key?(key)
        return @outcome unless @outcome == :accepted

        @claimed[key] = expires_at
        :accepted
      end
    end
  end

  def setup
    @fixture = JSON.parse(File.read(FIXTURE))
    @config = @fixture.fetch("expected_identity")
    @clock = @fixture.fetch("now")
    @network = []
    @checks = []
    @transport = lambda do |url|
      @network << url
      JSON.generate(@fixture.fetch("discovery").fetch(url))
    end
    @revoke = ->(issuer, jti) { @checks << [issuer, jti]; :active }
    @store = ClaimStore.new
  end

  def make_resource(**options)
    defaults = {
      resource_id: @config.fetch("audience"), request_origin: @config.fetch("audience"),
      trusted_person_servers: [@config.fetch("issuer")], revocation: @revoke,
      post: AAuth::PostProfile.new(replay_store: @store, replay_namespace: "person-tests"),
      transport: @transport, clock: -> { @clock }
    }
    Resource.new(**defaults.merge(options))
  end

  def request(name)
    fixture = @fixture.fetch("requests").find { |row| row.fetch("name") == name }
    {
      method: fixture.fetch("method"), authority: fixture.fetch("authority"),
      target: fixture.fetch("target"), headers: fixture.fetch("headers"),
      body: fixture["body_base64"] && Base64.strict_decode64(fixture.fetch("body_base64"))
    }
  end

  def assert_identity(result)
    assert result.success?, result.error.inspect
    assert_equal @config.fetch("issuer"), result.identity.issuer
    assert_equal @config.fetch("subject"), result.identity.subject
    assert_empty result.response_headers
  end

  def test_go_fixture_get_reconstructs_signature_after_https_ingress
    result = make_resource.verify_request(**request("person_to_resource_get"))
    assert_identity(result)
    assert_nil result.verified_body
    assert_equal [[@config.fetch("issuer"), "pt-fixture-01"]], @checks
    assert_empty @store.claimed
  end

  def test_go_fixture_json_post_returns_exact_immutable_body_through_replay_gate
    receiver = make_resource
    wire = request("person_to_resource_post")
    result = receiver.verify_request(**wire)
    assert_identity(result)
    assert_equal wire.fetch(:body), result.verified_body
    assert_predicate result.verified_body, :frozen?
    assert_equal 1, @store.claimed.size
    duplicate = receiver.verify_request(**wire)
    assert_equal :replay_detected, duplicate.error
    assert_nil duplicate.identity
    assert_nil duplicate.verified_body
  end

  def test_unsigned_and_structured_agent_preflight_only_request_person_token
    wire = request("person_to_resource_get")
    absent = make_resource.verify_request(**wire.merge(headers: {}))
    agent = make_resource(request_origin: "https://ps.example").verify_request(**request("agent_to_ps"))
    [absent, agent].each do |result|
      assert_equal :challenge, result.error
      assert_equal({"AAuth-Requirement" => "requirement=person-token"}, result.response_headers)
      assert_nil result.identity
      refute result.success?
    end
    assert_empty @network
    assert_empty @checks
  end

  def test_route_requires_configured_authority_and_disallows_mixed_authentication
    wire = request("person_to_resource_get")
    receiver = make_resource
    origin = receiver.verify_request(**wire.merge(authority: "unconfigured.example"))
    assert_equal :unsupported_request, origin.error
    mixed = receiver.verify_request(**wire.merge(headers: wire[:headers].merge("Authorization" => "example")))
    assert_equal :invalid_input, mixed.error
    refute mixed.success?
    assert_empty @network
  end

  def test_unsigned_post_respects_intake_limits_before_challenge
    receiver = make_resource
    wire = request("person_to_resource_post")
    assert_equal :unsupported_media_type,
                 receiver.verify_request(**wire.merge(headers: {"Content-Type" => "text/plain"})).error
    assert_equal :unsupported_media_type, receiver.verify_request(**wire.merge(headers: {})).error
    small = AAuth::PostProfile.new(replay_store: @store, replay_namespace: "person-tests", max_body_bytes: 1)
    assert_equal :payload_too_large,
                 make_resource(post: small).verify_request(**wire.merge(headers: {"Content-Type" => "application/json"})).error
    assert_empty @network
    assert_empty @checks
  end

  def test_missing_http_proof_never_claims_replay_or_revocation
    wire = request("person_to_resource_post")
    incomplete = wire[:headers].reject { |key, _| key.casecmp?("signature") }
    result = make_resource.verify_request(**wire.merge(headers: incomplete))
    assert_equal :invalid_signature, result.error
    assert_nil result.identity
    assert_nil result.verified_body
    assert_empty @store.claimed
    assert_empty @checks
    assert_empty @network
  end

  def test_concurrent_copies_share_one_atomic_claim
    receiver = make_resource
    wire = request("person_to_resource_post")
    results = 4.times.map { Thread.new { receiver.verify_request(**wire) } }.map(&:value)
    assert_equal 1, results.count(&:success?)
    assert_equal 3, results.count { |outcome| outcome.error == :replay_detected && outcome.identity.nil? }
    assert_equal 1, @store.claimed.size
  end

  def test_revocation_failure_and_replay_unavailability_never_release_identity_or_body
    wire = request("person_to_resource_post")
    unavailable = make_resource(revocation: ->(*) { :unknown }).verify_request(**wire)
    assert_equal :revocation_unavailable, unavailable.error
    assert_empty unavailable.response_headers
    assert_nil unavailable.identity
    assert_nil unavailable.verified_body
    assert_empty @store.claimed

    @store = ClaimStore.new(outcome: :unknown)
    indeterminate = make_resource.verify_request(**wire)
    assert_equal :replay_unavailable, indeterminate.error
    assert_nil indeterminate.identity
    assert_nil indeterminate.verified_body
  end

  def test_final_freshness_after_post_replay_io
    token = @fixture.fetch("person_response").fetch("body")
    token = JSON.parse(token) if token.instance_of?(String)
    exp = JSON.parse(Base64.urlsafe_decode64(token.fetch("person_token").split(".")[1])).fetch("exp")
    @store = ClaimStore.new { @clock = exp }
    result = make_resource.verify_request(**request("person_to_resource_post"))
    assert_equal :expired_jwt, result.error
    assert_nil result.identity
    assert_nil result.verified_body
    assert_equal 1, @store.claimed.size
  end

  def test_result_does_not_accidentally_serialize_directed_subject_or_body
    result = make_resource.verify_request(**request("person_to_resource_post"))
    assert_identity(result)
    [result, result.identity].each do |object|
      refute_includes object.inspect, @config.fetch("subject")
      assert_raises(TypeError) { YAML.dump(object) }
      assert_raises(TypeError) { JSON.generate(object) }
      assert_raises(TypeError) { Marshal.dump(object) }
      refute_respond_to object, :to_h
      refute_respond_to object, :deconstruct
      refute_respond_to object, :deconstruct_keys
    end
  end

  def test_shared_fetch_budget_accounts_for_person_and_agent_provider_role
    budget = AAuth::PersonIdentity::KeyFetchBudget.new(monotonic_clock: -> { @clock })
    issuer = @config.fetch("issuer")
    assert_identity(make_resource(fetch_budget: budget).verify_request(**request("person_to_resource_get")))
    resolver = AAuth::IssuerKeys.new(fetch_budget: budget, monotonic_clock: -> { @clock }, transport: lambda do |url|
      @network << url
      JSON.generate("issuer" => issuer, "jwks_uri" => issuer + "/ap-keys")
    end)
    assert_raises(AAuth::IssuerKeys::Unavailable) { resolver.resolve(issuer, "unused") }
    refute_includes @network, issuer + "/ap-keys"
    assert_includes @network, issuer + "/.well-known/aauth-agent.json"
  end
end
