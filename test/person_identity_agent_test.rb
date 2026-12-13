# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require_relative "../lib/aauth/person_identity/agent"

class PersonIdentityAgentTest < Minitest::Test
  Agent = AAuth::PersonIdentity::Agent
  PS = "https://ps.example"
  RESOURCE = "https://resource.example"
  AP = "https://ap.example"

  def setup
    @fixture = JSON.parse(File.read(File.expand_path("../research/person_identity_wire/person_identity.json", __dir__)))
    request = @fixture.fetch("requests").find { |row| row.fetch("name") == "agent_to_ps" }
    key_field = request.fetch("headers").find { |name, _| name.casecmp?("signature-key") }.last
    @agent_token = key_field.match(/jwt="([^"]+)"/)[1]
    @body = @fixture.fetch("person_response").fetch("body")
    @body = JSON.generate(@body) if @body.is_a?(Hash)
    @now = @fixture.fetch("now")
    @tick = 0
    @calls = []
    seed = OpenSSL::Digest::SHA256.digest("aauth-draft-00-public-test-fixture:agent")
    @private_key = OpenSSL::PKey.read(["302e020100300506032b657004220420"].pack("H*") + seed)
  end

  def agent(**options)
    Agent.new(
      **{
        person_server: PS, private_key: @private_key, agent_token: @agent_token,
        trusted_agent_providers: [AP], resources: {RESOURCE => RESOURCE}, clock: -> { @now },
        monotonic_clock: -> { @tick },
        transport: ->(url) { @calls << url; JSON.generate(@fixture.fetch("discovery").fetch(url)) }
      }.merge(options)
    )
  end

  def response(exchange, status: 200, headers: {}, body: @body, origin: PS, request: exchange.request)
    Agent::Response.new(request:, origin:, status:, headers:, body:)
  end

  def test_full_positive_fixture_exchange
    requester = agent
    exchange = requester.begin_acquisition(resource_id: RESOURCE, interaction: true)
    assert_equal "/person", exchange.request.target
    assert_equal "POST", exchange.request.method
    assert_equal({"resource" => RESOURCE, "capabilities" => ["interaction"]}, JSON.parse(exchange.request.body))
    step = exchange.receive(response: response(exchange))
    assert_equal :complete, step.state
    assert_same step.credential, requester.cached_credential(resource_id: RESOURCE)
    request = requester.sign_request(credential: step.credential, method: "POST", target: "/members/search", body: '{"q":"tea"}')
    assert_equal "resource.example", request.authority
    assert_equal '{"q":"tea"}', request.body
    assert_includes request.headers.fetch("signature-key"), JSON.parse(@body).fetch("person_token")
    refute_includes request.headers.fetch("signature-key"), @agent_token
    assert_equal [AP + "/.well-known/aauth-agent.json", AP + "/keys", PS + "/.well-known/aauth-person.json",
                  PS + "/.well-known/aauth-person.json", PS + "/keys"], @calls
  end

  def test_relative_location_with_unknown_body_status_is_pending
    requester = agent
    exchange = requester.begin_acquisition(resource_id: RESOURCE)
    step = exchange.receive(response: response(exchange, status: 202,
      headers: {"Location" => "/await?x=2", "Cache-Control" => "no-store"}, body: '{"status":"future-state"}'))
    assert_predicate step, :pending?
    assert_equal 5, step.retry_after
    assert_equal :poll_too_early, assert_raises(Agent::Error) { exchange.poll_request }.code
    @tick = 5
    poll = exchange.poll_request
    assert_equal "GET", poll.method
    assert_equal "/await?x=2", poll.target
    assert_nil poll.body
    assert_includes poll.headers["signature-key"], @agent_token
    step = exchange.receive(response: response(exchange, status: 429, body: nil))
    assert_equal :backoff, step.state
    assert_equal 10, step.retry_after
    @tick = 15
    exchange.poll_request
    assert_equal :complete, exchange.receive(response: response(exchange)).state
  end

  def test_no_location_does_not_trigger_polling
    exchange = agent.begin_acquisition(resource_id: RESOURCE)
    step = exchange.receive(response: response(exchange, status: 202))
    refute_predicate step, :pending?
    assert_nil step.credential
    assert_equal :not_pending, assert_raises(Agent::Error) { exchange.poll_request }.code
  end

  def test_explicit_user_interaction_requires_opt_in
    headers = {"location" => "/await", "retry-after" => "2", "cache-control" => "no-store",
               "aauth-requirement" => 'requirement=interaction;url="https://ps.example/approve";code="A1B2-C3D4"'}
    requester = agent
    exchange = requester.begin_acquisition(resource_id: RESOURCE, interaction: true)
    step = exchange.receive(response: response(exchange, status: 202, headers:, body: '{"status":"pending"}'))
    assert_equal :interaction, step.state
    assert_equal "https://ps.example/approve?code=A1B2-C3D4", step.interaction_url
    exchange = requester.begin_acquisition(resource_id: RESOURCE)
    step = exchange.receive(response: response(exchange, status: 202, headers:, body: '{"status":"pending"}'))
    assert_equal :unsupported, step.state
  end

  def test_receipts_cannot_cross_exchanges_and_new_generation_wins
    requester = agent
    first = requester.begin_acquisition(resource_id: RESOURCE)
    second = requester.begin_acquisition(resource_id: RESOURCE)
    assert_equal :unmatched_response, assert_raises(Agent::Error) { second.receive(response: response(first)) }.code
    step = first.receive(response: response(first))
    assert_equal :superseded_acquisition, step.error
    good = second.receive(response: response(second))
    assert_equal :complete, good.state
    assert_equal :invalid_person_credential, assert_raises(Agent::Error) {
      agent.sign_request(credential: good.credential, method: "GET", target: "/members")
    }.code
  end

  def test_host_approved_issuer_and_signed_ps_designation
    assert_equal :invalid_agent_token, assert_raises(Agent::Error) { agent(trusted_agent_providers: ["https://other.example"]) }.code
    assert_empty @calls
    assert_equal :person_server_mismatch, assert_raises(Agent::Error) { agent(person_server: "https://other.example") }.code
    assert_equal [AP + "/.well-known/aauth-agent.json", AP + "/keys"], @calls
  end

  def test_refresh_margin_and_exact_expiry
    requester = agent
    exchange = requester.begin_acquisition(resource_id: RESOURCE)
    step = exchange.receive(response: response(exchange))
    @now = step.credential.expires_at - 300
    assert_nil requester.cached_credential(resource_id: RESOURCE)
    @now += 300
    assert_equal :person_token_expired, assert_raises(Agent::Error) {
      requester.sign_request(credential: step.credential, method: "GET", target: "/members")
    }.code
  end

  def test_acquisition_cannot_outlive_poll_window_and_step_not_serializable
    requester = agent
    exchange = requester.begin_acquisition(resource_id: RESOURCE)
    wrapped = response(exchange)
    @tick = 1200
    step = exchange.receive(response: wrapped)
    assert_equal :expired, step.state
    assert_raises(TypeError) { JSON.generate(wrapped) }
    assert_raises(TypeError) { YAML.dump(step) }
    assert_raises(TypeError) { Marshal.dump(requester) }
  end

  def test_delayed_key_lookup_cannot_store_credential_after_deadline
    transport = lambda do |url|
      @tick = 1200 if url == PS + "/keys"
      JSON.generate(@fixture.fetch("discovery").fetch(url))
    end
    requester = agent(transport:)
    exchange = requester.begin_acquisition(resource_id: RESOURCE)
    @tick = 1199
    step = exchange.receive(response: response(exchange))
    assert_equal :expired, step.state
    assert_equal :expired_acquisition, step.error
    assert_nil requester.cached_credential(resource_id: RESOURCE)
  end

  def test_recognized_problem_is_typed_without_returning_remote_detail
    exchange = agent.begin_acquisition(resource_id: RESOURCE)
    step = exchange.receive(response: response(exchange, status: 403, headers: {"Content-Type" => "application/problem+json"},
      body: '{"error":"abandoned","detail":"private detail"}'))
    assert_equal :refused, step.state
    assert_equal :abandoned, step.error
    refute_includes step.inspect, "private detail"
  end

  def test_ps_endpoint_metadata_is_reused_until_ttl
    requester = agent
    requester.begin_acquisition(resource_id: RESOURCE)
    requester.begin_acquisition(resource_id: RESOURCE)
    assert_equal 1, @calls.count(PS + "/.well-known/aauth-person.json")
    @tick = 301
    requester.begin_acquisition(resource_id: RESOURCE)
    assert_equal 2, @calls.count(PS + "/.well-known/aauth-person.json")
  end

  def test_ap_and_ps_share_the_same_issuer_scoped_key_fetch_budget
    claims = []
    budget = Object.new
    budget.define_singleton_method(:claim) { |issuer| claims << issuer; true }
    requester = agent(fetch_budget: budget)
    exchange = requester.begin_acquisition(resource_id: RESOURCE)
    assert_equal :complete, exchange.receive(response: response(exchange)).state
    assert_equal [AP, PS], claims
  end

  def test_trusted_transport_header_snapshot_has_an_aggregate_limit
    exchange = agent.begin_acquisition(resource_id: RESOURCE)
    oversized = {"x-fixture" => Array.new(6, "x" * 16_384)}
    error = assert_raises(Agent::Error) { response(exchange, headers: oversized) }
    assert_equal :invalid_response, error.code
  end

  def test_resource_requirement_is_typed_and_singleton
    fields = {"AAuth-Requirement" => ["requirement=person-token"]}
    assert Agent.person_token_required?(status: 401, headers: fields)
    refute Agent.person_token_required?(status: 200, headers: fields)
    refute Agent.person_token_required?(status: 401, headers: fields.merge("aauth-requirement" => "requirement=person-token"))
    refute Agent.person_token_required?(status: 401, headers: {"AAuth-Requirement" => 'requirement="person-token"'})
  end
end
