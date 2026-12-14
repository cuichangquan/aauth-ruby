# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/ps_authorization/agent"
require_relative "../lib/aauth/ps_authorization/resource"

class PSAuthorizationAgentTest < Minitest::Test
  Agent = AAuth::PSAuthorization::Agent
  FIXTURE = File.expand_path("../research/ps_authorization_wire/ps_authorization.json", __dir__)

  def setup
    @fixture = JSON.parse(File.read(FIXTURE))
    @resource, @ps = @fixture.fetch("expected").values_at("audience", "issuer")
    @now = @fixture.fetch("now")
    @tick = 100.0
    wire = @fixture.fetch("requests")
    request = wire.find { |entry| entry.fetch("name") == "redeem_at_ps" }
    @app = Agent.new(person_server: @ps, resource_id: @resource, request_origin: @resource, private_key: fixture_key,
                     trusted_agent_providers: ["https://ap.example"], agent_token: request.fetch("headers").fetch("signature-key").split('"').fetch(1),
                     transport: ->(url) { JSON.generate(@fixture.fetch("discovery").fetch(url)) },
                     clock: -> { @now }, monotonic_clock: -> { @tick })
    @expected_post = JSON.parse(Base64.strict_decode64(request.fetch("body_base64")))
    @person = @app.person_credential(@expected_post.fetch("presented_token"))
  end

  def test_existing_person_identity_client_can_transfer_opaque_credential_without_a_second_jwks_fetch
    key_lookups = []
    agent_header = @fixture.fetch("requests").find { |request| request["name"] == "redeem_at_ps" }
    identity = AAuth::PersonIdentity::Agent.new(
      person_server: @ps, private_key: fixture_key,
      agent_token: agent_header.fetch("headers").fetch("signature-key").split('"').fetch(1),
      trusted_agent_providers: ["https://ap.example"], resources: {@resource => @resource},
      transport: ->(url) { key_lookups << url; JSON.generate(@fixture.fetch("discovery").fetch(url)) },
      clock: -> { @now }, monotonic_clock: -> { @tick }
    )
    acquisition = identity.begin_acquisition(resource_id: @resource)
    ptoken = @expected_post.fetch("presented_token")
    person = acquisition.receive(response: wire(acquisition.request, @ps, 200,
      {"Content-Type" => "application/json"}, JSON.generate("person_token" => ptoken)))
    refute_nil person.credential
    planner = Agent.from_person_identity(agent: identity, resource_id: @resource)
    credential = planner.person_credential(person.credential)
    request = planner.prepare(credential:, method: "GET", target: "/orders").request
    assert_match(/#{Regexp.escape(ptoken)}/, request.headers.fetch("signature-key"))
    assert_equal 1, key_lookups.count(@ps + "/keys")
    assert_equal 1, key_lookups.count("https://ap.example/keys")
    refute_includes person.credential.inspect, ptoken
  end

  def test_explicit_401_post_retry_preserves_original_bytes_and_can_only_be_prepared_once
    original = attempt
    redemption = authorize(original, status: 401)
    assert_equal "POST", redemption.request.method
    assert_equal "ps.example", redemption.request.authority
    assert_equal "/token", redemption.request.target
    assert_equal @expected_post, JSON.parse(redemption.request.body)

    done = redemption.receive(response: ps_success(redemption.request))
    assert_equal :authorized, done.state
    assert_equal ["orders:read"], done.credential.scopes
    assert_equal :explicit_retry, done.delivery.mode

    retry_request = done.delivery.next_attempt.request
    assert_equal ["POST", original.request.target, original.request.body],
                 [retry_request.method, retry_request.target, retry_request.body]
    assert_match(/#{Regexp.escape(@fixture.fetch("auth_response").fetch("body").fetch("auth_token"))}/,
                 retry_request.headers.fetch("signature-key"))
    assert_equal :not_pending, assert_raises(Agent::Error) { done.delivery.next_attempt }.code
  end

  def test_ps_and_resource_pending_use_distinct_signed_gets_and_locationless_result_ends_polling
    original = attempt
    redemption = authorize(original, status: 202)
    signed_ps_post = redemption.request
    step = redemption.receive(response: wire(signed_ps_post, @ps, 202,
                                             {"Location" => "/waiting/ps", "Cache-Control" => "no-store"}, pending_json))
    assert step.pending?
    assert_equal 5, step.retry_after
    assert_equal :poll_too_early, assert_raises(Agent::Error) { redemption.poll_request }.code
    @tick += 5
    ps_poll = redemption.poll_request
    assert_equal ["GET", "ps.example", "/waiting/ps", nil], [ps_poll.method, ps_poll.authority, ps_poll.target, ps_poll.body]
    assert_equal signed_ps_post.headers.fetch("signature-key"), ps_poll.headers.fetch("signature-key")
    done = redemption.receive(response: ps_success(ps_poll))
    assert_equal :authorized, done.state
    delivery = done.delivery
    assert_equal :held_resource, delivery.mode
    resource_poll = delivery.next_attempt.request
    assert_equal ["GET", "resource.example", "/waiting/resource", nil],
                 [resource_poll.method, resource_poll.authority, resource_poll.target, resource_poll.body]
    refute_equal ps_poll.headers.fetch("signature-key"), resource_poll.headers.fetch("signature-key")
    delivery.mark_poll_response_lost
    assert_equal :poll_too_early, assert_raises(Agent::Error) { delivery.next_attempt }.code
    @tick += 5
    repeated = delivery.next_attempt.request
    refute_same resource_poll, repeated
    assert_equal resource_poll.headers.fetch("signature-key"), repeated.headers.fetch("signature-key")
    step = delivery.receive(response: wire(repeated, @resource, 202, {"Content-Type" => "application/json"}, '{"result":"queued"}'))
    assert_equal :resource_result, step.state
    assert_equal '{"result":"queued"}', step.response.body
    assert_equal :not_pending, assert_raises(Agent::Error) { delivery.next_attempt }.code
  end

  def test_ps_locationless_pending_is_not_a_resource_result
    redemption = authorize(attempt, status: 401)
    step = redemption.receive(response: wire(redemption.request, @ps, 202, {}, pending_json))
    assert_equal [:error, :invalid_pending_response], [step.state, step.error]
    assert_nil step.credential
  end

  def test_denied_approval_has_no_delivery
    redemption = authorize(attempt, status: 401)
    step = redemption.receive(response: wire(redemption.request, @ps, 403, {}, nil))
    assert_equal :denied, step.state
    assert_nil step.delivery
  end

  def test_authenticated_step_up_presents_the_prior_auth_token
    first = authorize(attempt, status: 401)
    auth = first.receive(response: ps_success(first.request)).credential
    signed = @app.prepare(credential: auth, method: "GET", target: "/orders/count")
    resource = AAuth::PSAuthorization::Resource
    endpoint = resource.new(resource_id: @resource, request_origin: @resource, person_server: @ps,
                            scope_descriptions: {"orders:count" => "Count your orders"},
                            signing_key: fixture_key("resource"), key_id: "resource-test",
                            revocation: ->(**) { resource::Observation.new(:active, @now, @now + 10) },
                            transport: ->(url) { JSON.generate(@fixture.fetch("discovery").fetch(url)) },
                            clock: -> { @now })
    request = signed.request
    challenge = endpoint.admit_request(method: request.method, target: request.target, authority: request.authority,
                                       headers: request.headers, policy: ->(_) {
                                         resource::Decision.challenge(required_scopes: ["orders:count"])
                                       })
    assert_equal :auth_token_required, challenge.error
    reply = wire(request, @resource, challenge.status, challenge.response_headers, nil)
    exchange = @app.begin_authorization(attempt: signed, response: reply, allowed_scopes: ["orders:count"])
    body = JSON.parse(exchange.request.body)
    assert_equal @fixture.fetch("auth_response").fetch("body").fetch("auth_token"), body.fetch("presented_token")
    refute_equal @expected_post.fetch("resource_token"), body.fetch("resource_token")
  end

  def test_state_handles_cannot_be_duplicated_or_reused
    original = attempt
    assert_raises(TypeError) { original.dup }
    redemption = authorize(original, status: 401)
    assert_raises(TypeError) { redemption.clone }
    assert_equal :attempt_consumed, assert_raises(Agent::Error) { authorize(original, status: 401) }.code
    done = redemption.receive(response: ps_success(redemption.request))
    assert_raises(TypeError) { done.credential.dup }
    assert_raises(TypeError) { done.delivery.dup }
  end

  def test_app_scope_policy_controls_redemption
    original = attempt
    assert_equal :scope_not_allowed, assert_raises(Agent::Error) {
      authorize(original, status: 401, allowed: ["orders:count"])
    }.code
  end

  private

  def fixture_key(role = "agent")
    seed = OpenSSL::Digest::SHA256.digest("aauth-draft-00-ps-authorization-public-test-fixture:#{role}")
    der = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Integer.new(0),
      OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
      OpenSSL::ASN1::OctetString.new(OpenSSL::ASN1::OctetString.new(seed).to_der)
    ])
    OpenSSL::PKey.read(der.to_der)
  end

  def attempt
    @app.prepare(credential: @person, method: "POST", target: "/orders/search", body: "{\"query\":\"紅茶\"}\n")
  end

  def authorize(original, status:, allowed: ["orders:read"])
    headers = @fixture.fetch("challenge").fetch("headers").dup
    if status == 202
      headers.merge!("Location" => "/waiting/resource", "Cache-Control" => "no-store")
    end
    response = wire(original.request, @resource, status, headers, status == 202 ? pending_json : nil)
    @app.begin_authorization(attempt: original, response:, allowed_scopes: allowed)
  end

  def wire(request, origin, status, headers, body) = Agent::Response.new(request:, origin:, status:, headers:, body:)

  def ps_success(request)
    fixture = @fixture.fetch("auth_response")
    wire(request, @ps, 200, fixture.fetch("headers"), JSON.generate(fixture.fetch("body")))
  end

  def pending_json = '{"status":"pending"}'
end
