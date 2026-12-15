# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"

class FederatedExchangeTest < Minitest::Test
  Fed = AAuth::FederatedAuthorization
  Decision = Fed::Resource::Decision
  AP = "https://ap.example"
  PS = "https://ps.example"
  AS = "https://access.example"
  RESOURCE = "https://resource.example"
  FIXTURE = File.expand_path("../research/ps_authorization_wire/ps_authorization.json", __dir__)

  class Store
    def initialize
      @claims = {}
      @lock = Mutex.new
    end

    def claim(key:, expires_at:)
      @lock.synchronize do
        return :duplicate if @claims.key?(key)
        @claims[key] = expires_at
        :accepted
      end
    end
  end

  def setup
    @fixture = JSON.parse(File.read(FIXTURE))
    assert_equal RESOURCE, @fixture.fetch("expected").fetch("audience")
    @now, @tick = @fixture.fetch("now"), 100
    @as_key = OpenSSL::PKey.generate_key("ED25519")
    raw = OpenSSL::ASN1.decode(@as_key.public_to_der).value.fetch(1).value
    @metadata = @fixture.fetch("discovery").merge(
      "#{AS}/.well-known/aauth-access.json" => {"issuer" => AS, "jwks_uri" => "#{AS}/keys", "auth_token_endpoint" => "#{AS}/token"},
      "#{AS}/keys" => {"keys" => [{"kid" => "as", "kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519",
                                 "x" => Base64.urlsafe_encode64(raw, padding: false)}]}
    )
    @clock, @monotonic = -> { @now }, -> { @tick }
    @transport = ->(url) { JSON.generate(@metadata.fetch(url)) }
    @statuses, @issued, @calls = {}, {}, 0
    @revocation = lambda do |kind:, issuer:, jti:|
      state = @statuses.fetch([kind, issuer], :active)
      next nil if state == :unavailable
      at = state == :stale ? @now - 31 : @now
      Fed::Resource::Observation.new(status: state == :stale ? :active : state, observed_at: at, valid_until: @now + 60)
    end
    @claim = lambda do |id:, evidence:, scopes:|
      refute_empty scopes
      assert_equal RESOURCE, evidence.resource
      !@issued.key?(id) && (@issued[id] = true)
    end
    @access = Fed::AccessServer.new(issuer: AS, token_target: "/token", signing_key: @as_key, key_id: "as",
      trusted_person_servers: [PS], trusted_resources: [RESOURCE], trusted_agent_providers: [AP],
      post: profile("access"), claim_issuance: @claim, **common)
    @person = Fed::PersonServer.new(issuer: PS, access_server: AS, auth_token_target: "/token",
      trusted_resources: [RESOURCE], trusted_agent_providers: [AP],
      signing_key: fixture_key("ps"), key_id: "ps-test", post: profile("person"), disclosed_claims: ["email"], **common)
    @resource = Fed::Resource.new(resource_id: RESOURCE, request_origin: RESOURCE, person_server: PS, access_server: AS,
      scope_descriptions: {"orders:read" => "Read orders"}, signing_key: fixture_key("resource"), key_id: "resource-test",
      post: profile("resource"), **common)
    redeem = @fixture.fetch("requests").find { _1["name"] == "redeem_at_ps" }
    agent_token = redeem.fetch("headers").fetch("signature-key").split('"')[1]
    @agent = Fed::Agent.new(person_server: PS, access_server: AS, resource_id: RESOURCE, request_origin: RESOURCE,
      private_key: fixture_key("agent"), agent_token:, trusted_agent_providers: [AP], clock: @clock,
      monotonic_clock: @monotonic, transport: @transport)
    wire = JSON.parse(Base64.strict_decode64(redeem.fetch("body_base64"))).fetch("presented_token")
    @credential = @agent.person_credential(wire)
  end

  def test_four_party_direct_exchange_retains_exact_json_and_separate_app_policy
    original, agent_exchange, ps_exchange = begin_exchange
    exchange = at_access(ps_exchange)
    grant = @access.issue(exchange:, scopes: ["orders:read"], lifetime: 600)
    ps_claimed = ps_exchange.receive(response: response(ps_exchange.request, AS, 200, json, grant.body))
    assert_equal :authorized, ps_claimed.state
    assert_empty ps_claimed.grant.inspect.scan(/#{Regexp.escape(grant.auth_token)}/)
    result = agent_exchange.receive(response: response(agent_exchange.request, PS, 200, json, ps_claimed.grant.body))
    assert_equal :authorized, result.state
    assert_equal 0, @calls
    continuation = result.delivery.next_attempt.request
    admitted = visit(continuation, Decision.allow(required_scopes: ["orders:read"]))
    assert admitted.authorized?
    assert_equal PS, admitted.evidence.issuer
    assert_equal original.request.body, admitted.evidence.verified_body
    @calls += 1
    assert_equal 1, @calls
    assert_equal :issuance_denied,
      assert_raises(Fed::Error) { @access.issue(exchange:, scopes: ["orders:read"]) }.code
  end

  def test_deferred_claims_use_explicit_same_target_and_still_require_original_token_freshness
    _original, _agent_exchange, ps_exchange = begin_exchange
    exchange = at_access(ps_exchange)
    path = "/pending/#{SecureRandom.hex(24)}"
    pending = @access.hold(exchange:, pending_target: path)
    h = json.merge("Cache-Control" => "no-store", "Retry-After" => "0", "Location" => path,
                   "AAuth-Requirement" => "requirement=claims")
    step = ps_exchange.receive(response: response(ps_exchange.request, AS, 202, h,
      JSON.generate("status" => "pending", "required_claims" => ["email"])))
    assert_equal :claims, step.state
    assert_equal :continuation_required, assert_raises(Fed::Error) { ps_exchange.poll_request }.code
    q = ps_exchange.claims_request(claims: {"email" => "fixture@example.invalid"})
    assert_equal ["POST", path], [q.method, q.target]
    admitted = @access.admit_continuation(exchange: pending, method: q.method, authority: q.authority,
                                          target: q.target, headers: q.headers, body: q.body)
    assert_equal q.body, admitted.verified_body
    assert_equal :invalid_pending,
      assert_raises(Fed::Error) { @access.issue(exchange: pending, scopes: ["orders:read"]) }.code

    @statuses[[:resource, RESOURCE]] = :revoked
    denial = assert_raises(Fed::Error) do
      @access.issue(exchange: pending, continuation: admitted, scopes: ["orders:read"])
    end
    assert_equal :revoked_jwt, denial.code
    assert_empty @issued
    assert_equal 0, @calls
  end

  def test_opacity_of_host_policy_for_stale_revocation
    _original, _agent_exchange, ps_exchange = begin_exchange
    @statuses[[:resource, RESOURCE]] = :stale
    assert_equal :revocation_unavailable, assert_raises(Fed::Error) { at_access(ps_exchange) }.code
    assert_empty @issued
  end

  private

  def common = {transport: @transport, clock: @clock, monotonic_clock: @monotonic, revocation: @revocation}
  def json = {"Content-Type" => "application/json"}
  def response(request, origin, status, headers, body) = Fed::PersonServer::HTTPResponse.new(request:, origin:, status:, headers:, body:)
  def profile(namespace) = AAuth::PostProfile.new(replay_store: Store.new, replay_namespace: namespace)

  def fixture_key(role)
    seed = OpenSSL::Digest::SHA256.digest("aauth-draft-00-ps-authorization-public-test-fixture:#{role}")
    der = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(0),
      OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
      OpenSSL::ASN1::OctetString.new(OpenSSL::ASN1::OctetString.new(seed).to_der)])
    OpenSSL::PKey.read(der.to_der)
  end

  def visit(q, decision)
    @resource.admit_request(method: q.method, authority: q.authority, target: q.target, headers: q.headers,
                            body: q.body, policy: ->(_) { decision })
  end

  def begin_exchange
    original = @agent.prepare(credential: @credential, method: "POST", target: "/orders/preview", body: "{\"item\":\"紅茶\"}\n")
    challenge = visit(original.request, Decision.challenge(required_scopes: ["orders:read"]))
    assert_equal 401, challenge.status
    agent_exchange = @agent.begin_authorization(attempt: original, response: response(original.request, RESOURCE,
                      challenge.status, challenge.response_headers, challenge.body), allowed_scopes: ["orders:read"])
    q = agent_exchange.request
    ps_exchange = @person.begin_exchange(authority: q.authority, target: q.target, headers: q.headers, body: q.body,
      authorize: ->(evidence) { evidence.resource == RESOURCE && evidence.requested_scopes == ["orders:read"] })
    [original, agent_exchange, ps_exchange]
  end

  def at_access(ps_exchange)
    q = ps_exchange.request
    @access.admit_request(authority: q.authority, target: q.target, headers: q.headers, body: q.body)
  end
end
