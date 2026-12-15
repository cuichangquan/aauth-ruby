# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/federated_authorization/agent"

class FederatedAgentTest < Minitest::Test
  Agent = AAuth::FederatedAuthorization::Agent
  FIXTURE = File.expand_path("../research/ps_authorization_wire/ps_authorization.json", __dir__)

  def setup
    @fixture = JSON.parse(File.read(FIXTURE))
    @resource, @ps = @fixture.fetch("expected").values_at("audience", "issuer")
    @as = "https://access.example"
    @now, @tick = @fixture.fetch("now"), 100
    @requests = []
    @go_ps_post = @fixture.fetch("requests").find { |request| request.fetch("name") == "redeem_at_ps" }
    @go_ps_payload = JSON.parse(Base64.strict_decode64(@go_ps_post.fetch("body_base64")))
    @as_key = OpenSSL::PKey.generate_key("ED25519")
    @lookup = @fixture.fetch("discovery").merge(
      "#{@as}/.well-known/aauth-access.json" =>
        {"issuer" => @as, "jwks_uri" => "#{@as}/keys", "auth_token_endpoint" => "#{@as}/token"},
      "#{@as}/keys" => {"keys" => [public_jwk(@as_key, "access-test")]}
    )
    @app = Agent.new(person_server: @ps, access_server: @as, resource_id: @resource, request_origin: @resource,
                     private_key: fixture_key("agent"), trusted_agent_providers: ["https://ap.example"],
                     agent_token:, transport:, clock: -> { @now }, monotonic_clock: -> { @tick })
    @person = @app.person_credential(@go_ps_payload.fetch("presented_token"))
  end

  def test_explicit_retry_preserves_the_signed_business_bytes_and_trusts_only_configured_as_role
    original = attempt(method: "POST", body: "{\"query\":\"紅茶\"}\n")
    redemption = begin_exchange(original)
    assert_equal ["POST", "ps.example", "/token"], [redemption.request.method, redemption.request.authority, redemption.request.target]
    assert_equal({"resource_token" => @challenge, "presented_token" => @go_ps_payload.fetch("presented_token")},
                 JSON.parse(redemption.request.body))
    assert_equal @go_ps_post.fetch("headers").fetch("signature-key"), redemption.request.headers.fetch("signature-key")

    done = redemption.receive(response: success(redemption.request))
    assert_equal :authorized, done.state
    assert_equal ["orders:read"], done.credential.scopes
    assert_includes @requests, "#{@as}/.well-known/aauth-access.json"
    refute_includes @requests, "#{@as}/.well-known/aauth-person.json"
    assert_equal :explicit_retry, done.delivery.mode
    retry_request = done.delivery.next_attempt.request
    assert_equal [original.request.method, original.request.target, original.request.body],
                 [retry_request.method, retry_request.target, retry_request.body]
    assert_equal "sig=jwt;jwt=\"#{@grant}\"", retry_request.headers.fetch("signature-key")
    assert_equal :not_pending, assert_raises(Agent::Error) { done.delivery.next_attempt }.code
  end

  def test_polls_only_original_ps_with_original_agent_token
    redemption = begin_exchange(attempt)
    initial = redemption.request
    reply = response(initial, @ps, 202,
                     {"Location" => "/waiting/1", "Cache-Control" => "no-store"}, '{"status":"pending"}')
    assert_equal :pending, redemption.receive(response: reply).state
    assert_equal :poll_too_early, assert_raises(Agent::Error) { redemption.poll_request }.code
    @tick += 5
    get = redemption.poll_request
    assert_equal ["GET", "ps.example", "/waiting/1", nil], [get.method, get.authority, get.target, get.body]
    assert_equal initial.headers.fetch("signature-key"), get.headers.fetch("signature-key")
    assert_equal :authorized, redemption.receive(response: success(get)).state
  end

  def test_foreign_pending_location_and_resource_held_challenge_are_outside_profile
    redemption = begin_exchange(attempt)
    reply = response(redemption.request, @ps, 202,
                     {"Location" => "#{@as}/pending", "Cache-Control" => "no-store"}, '{"status":"pending"}')
    step = redemption.receive(response: reply)
    assert_equal [:error, :invalid_location], [step.state, step.error]
    assert_nil step.credential
    assert_equal :not_pending, assert_raises(Agent::Error) { redemption.poll_request }.code

    same_attempt = attempt
    assert_equal :invalid_requirement, assert_raises(Agent::Error) { begin_exchange(same_attempt, status: 202) }.code
  end

  def test_clarification_is_one_explicit_signed_ps_post_then_get
    redemption = begin_exchange(attempt, interaction: true)
    initial = redemption.request
    step = redemption.receive(response: clarification(initial))
    assert_equal :clarification, step.state
    assert_equal "なぜ必要ですか？", step.question
    refute_includes step.inspect, step.question
    assert_equal :clarification_required, assert_raises(Agent::Error) { redemption.poll_request }.code

    answer = redemption.answer_clarification(text: "Help me review my orders.")
    assert_equal ["POST", "ps.example", "/waiting/clarification"], [answer.method, answer.authority, answer.target]
    assert_equal initial.headers.fetch("signature-key"), answer.headers.fetch("signature-key")
    assert_equal({"action" => "clarification_response", "clarification_response" => "Help me review my orders."},
                 JSON.parse(answer.body))
    assert_equal :not_pending, assert_raises(Agent::Error) { redemption.answer_clarification(text: "again") }.code

    reply = response(answer, @ps, 202, {"Location" => "/waiting/clarification", "Cache-Control" => "no-store"},
                     '{"status":"pending"}')
    assert_equal :pending, redemption.receive(response: reply).state
    @tick += 5
    poll = redemption.poll_request
    assert_equal ["GET", "ps.example", "/waiting/clarification", nil], [poll.method, poll.authority, poll.target, poll.body]
    assert_equal :authorized, redemption.receive(response: success(poll)).state
  end

  def test_clarification_requires_opt_in_and_has_a_local_deadline
    ordinary = begin_exchange(attempt)
    rejected = ordinary.receive(response: clarification(ordinary.request))
    assert_equal [:unsupported, :interaction_not_enabled], [rejected.state, rejected.error]
    assert_equal :not_pending, assert_raises(Agent::Error) { ordinary.answer_clarification(text: "answer") }.code

    opted_in = begin_exchange(attempt, interaction: true)
    assert_equal :clarification, opted_in.receive(response: clarification(opted_in.request)).state
    @tick += 15
    assert_equal :expired_acquisition, assert_raises(Agent::Error) { opted_in.answer_clarification(text: "answer") }.code
  end

  def test_three_party_grant_is_not_substituted_for_the_federated_grant
    redemption = begin_exchange(attempt)
    old_response = @fixture.fetch("auth_response")
    step = redemption.receive(response: response(redemption.request, @ps, 200, old_response.fetch("headers"),
                                                 JSON.generate(old_response.fetch("body"))))
    assert_equal :error, step.state
    assert_nil step.credential
    assert_nil step.delivery
  end

  def test_step_up_binds_the_previously_presented_federated_auth_token
    first = begin_exchange(attempt)
    credential = first.receive(response: success(first.request)).credential
    prior = @grant
    presented_jti = JSON.parse(Base64.urlsafe_decode64(prior.split(".").fetch(1))).fetch("jti")
    scope = "orders:count"
    next_token = local_token(@go_ps_payload.fetch("resource_token"), fixture_key("resource"), {},
                             "aud" => @as, "jti" => "step-up", "presented_jti" => presented_jti, "scope" => scope)
    next_attempt = @app.prepare(credential:, method: "GET", target: "/orders/count")
    challenge = response(next_attempt.request, @resource, 401,
                         {"AAuth-Requirement" => "requirement=auth-token; resource-token=\"#{next_token}\""}, nil)
    exchange = @app.begin_authorization(attempt: next_attempt, response: challenge, allowed_scopes: [scope])
    assert_equal prior, JSON.parse(exchange.request.body).fetch("presented_token")
    new_grant = local_token(prior, @as_key, {}, "jti" => "step-up-grant", "scope" => scope)
    outcome = exchange.receive(response: response(exchange.request, @ps, 200, {"Content-Type" => "application/json"},
                                                  JSON.generate("auth_token" => new_grant)))
    assert_equal :authorized, outcome.state
    assert_equal [scope], outcome.credential.scopes
  end

  def test_bridge_reuses_person_identity_proof_and_ps_key_budget
    identity = AAuth::PersonIdentity::Agent.new(person_server: @ps, private_key: fixture_key("agent"),
      agent_token:, trusted_agent_providers: ["https://ap.example"], resources: {@resource => @resource},
      transport:, clock: -> { @now }, monotonic_clock: -> { @tick })
    @requests.clear
    acquisition = identity.begin_acquisition(resource_id: @resource)
    person = acquisition.receive(response: response(acquisition.request, @ps, 200,
      {"Content-Type" => "application/json"}, JSON.generate("person_token" => @go_ps_payload.fetch("presented_token"))))
    app = Agent.from_person_identity(agent: identity, resource_id: @resource, access_server: @as)
    credential = app.person_credential(person.credential)
    assert_instance_of Agent::Attempt, app.prepare(credential:, method: "GET", target: "/orders")
    assert_equal 1, @requests.count("#{@ps}/keys")
    assert_equal @as, app.access_server
    assert_raises(ArgumentError) { Agent.from_person_identity(agent: identity, resource_id: @resource, access_server: @ps) }
  end

  private

  def fixture_key(role)
    seed = OpenSSL::Digest::SHA256.digest("aauth-draft-00-ps-authorization-public-test-fixture:#{role}")
    der = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Integer.new(0),
      OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
      OpenSSL::ASN1::OctetString.new(OpenSSL::ASN1::OctetString.new(seed).to_der)
    ])
    OpenSSL::PKey.read(der.to_der)
  end

  def b64(value) = Base64.urlsafe_encode64(value, padding: false)

  def public_jwk(key, kid)
    bytes = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
    {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "kid" => kid, "x" => b64(bytes)}
  end

  def local_token(source, key, header_edits, claim_edits)
    header, claims = source.split(".").take(2).map { |part| JSON.parse(Base64.urlsafe_decode64(part)) }
    input = [header.merge(header_edits), claims.merge(claim_edits)].map { |part| b64(JSON.generate(part)) }.join(".")
    "#{input}.#{b64(key.sign(nil, input))}"
  end

  def agent_token = @go_ps_post.fetch("headers").fetch("signature-key").split('"').fetch(1)
  def transport = ->(url) { @requests << url; JSON.generate(@lookup.fetch(url)) }
  def response(request, origin, status, headers, body) = Agent::Response.new(request:, origin:, status:, headers:, body:)

  def attempt(method: "GET", body: nil) = @app.prepare(credential: @person, method:, target: "/orders?limit=1", body:)

  def begin_exchange(original, status: 401, interaction: false)
    @challenge = local_token(@go_ps_payload.fetch("resource_token"), fixture_key("resource"), {}, "aud" => @as)
    headers = {"AAuth-Requirement" => "requirement=auth-token; resource-token=\"#{@challenge}\""}
    reply = response(original.request, @resource, status, headers, nil)
    @app.begin_authorization(attempt: original, response: reply, allowed_scopes: ["orders:read"], interaction:)
  end

  def clarification(request)
    response(request, @ps, 202,
             {"Location" => "/waiting/clarification", "Cache-Control" => "no-store", "Retry-After" => "0",
              "Content-Type" => "application/json", "AAuth-Requirement" => "requirement=clarification"},
             JSON.generate("status" => "pending", "clarification" => "なぜ必要ですか？", "timeout" => 15))
  end

  def success(request)
    @grant = local_token(@fixture.fetch("auth_response").fetch("body").fetch("auth_token"), @as_key,
                         {"kid" => "access-test"}, "iss" => @as, "dwk" => "aauth-access.json")
    response(request, @ps, 200, {"Content-Type" => "application/json"}, JSON.generate("auth_token" => @grant))
  end
end
