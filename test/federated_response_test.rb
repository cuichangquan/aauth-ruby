# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "pp"
require_relative "../lib/aauth/federated_authorization/response"

class FederatedResponseTest < Minitest::Test
  Response = AAuth::FederatedAuthorization::Response
  ORIGIN = "https://as.example"
  TARGET = "/token"
  PENDING = "/token/pending/7xn"
  PENDING_FIELDS = {"Content-Type" => "application/json", "Cache-Control" => "private, no-store",
                    "Location" => PENDING, "Retry-After" => "0"}.freeze
  JSON_FIELDS = {"Content-Type" => "application/json"}.freeze
  PROBLEM_FIELDS = {"Content-Type" => "application/problem+json"}.freeze

  def parse(status:, headers: {}, body: nil, target: TARGET, prior_interval: nil)
    Response.parse(origin: ORIGIN, request_target: target, status:, headers:, body:, prior_interval:)
  end

  def pending(requirement: nil, body: {"status" => "pending"}, fields: PENDING_FIELDS, **options)
    fields = fields.merge("AAuth-Requirement" => requirement) if requirement
    parse(status: 202, headers: fields, body: JSON.generate(body), **options)
  end

  def assert_rejection(code, &)
    error = assert_raises(Response::Error, &)
    assert_equal code, error.code
    assert_nil error.cause
    error
  end

  def test_grant_is_a_wire_result_that_still_needs_verification
    bytes = +'{"auth_token":"head.payload.signature","expires_in":90}'
    value = parse(status: 200, headers: JSON_FIELDS, body: bytes)
    bytes.replace("changed input")
    assert_equal :grant, value.state
    assert_equal "head.payload.signature", value.auth_token
    assert_equal 90, value.expires_in
    refute_predicate value, :pending?
    assert_predicate value, :frozen?
    assert_predicate value.auth_token, :frozen?
    refute_includes value.inspect, "payload"
    assert_raises(TypeError) { JSON.generate(value) }
    assert_raises(TypeError) { Marshal.dump(value) }
  end

  def test_grant_requires_a_bounded_compact_token_and_well_formed_json
    assert_rejection(:invalid_grant) { parse(status: 200, headers: JSON_FIELDS, body: '{"auth_token":"invalid"}') }
    assert_rejection(:invalid_grant) do
      parse(status: 200, headers: JSON_FIELDS, body: '{"auth_token":"a.b.c","expires_in":10,"expires_in":11}')
    end
    assert_rejection(:invalid_grant) do
      parse(status: 200, headers: JSON_FIELDS, body: '{"auth_token":"a.b.c","expires_in":null}')
    end
    assert_rejection(:invalid_grant) do
      parse(status: 200, headers: JSON_FIELDS, body: '{"auth_token":"a.b.c","expires_in":3601}')
    end
    assert_rejection(:invalid_response) do
      parse(status: 200, headers: JSON_FIELDS.merge("Location" => PENDING), body: '{"auth_token":"a.b.c"}')
    end
  end

  def test_pending_status_and_default_interval
    state = pending(body: {"status" => "future-extension"}, fields: PENDING_FIELDS.reject { |key| key == "Retry-After" })
    assert_equal :pending, state.state
    assert_predicate state, :pending?
    assert_equal PENDING, state.poll_target
    assert_equal 5, state.retry_after
    assert_equal 0, pending.retry_after
    assert_equal :interacting, pending(body: {"status" => "interacting"}).state
    approval = pending(requirement: "requirement=approval")
    assert_equal :approval, approval.state
    assert_nil approval.auth_token
    assert_rejection(:invalid_interval) do
      pending(requirement: "requirement=approval", fields: PENDING_FIELDS.reject { |key| key == "Retry-After" })
    end
  end

  def test_no_location_is_terminal_and_does_not_become_a_grant
    state = parse(status: 202, headers: JSON_FIELDS, body: '{"auth_token":"a.b.c"}')
    assert_equal :complete, state.state
    assert_equal :no_auth_token, state.error
    refute_predicate state, :pending?
    assert_nil state.auth_token
    assert_rejection(:invalid_requirement) do
      parse(status: 202, headers: {"AAuth-Requirement" => "requirement=approval"})
    end
  end

  def test_pending_targets_are_same_origin_and_do_not_change_mid_exchange
    state = pending(fields: PENDING_FIELDS.merge("Location" => "#{ORIGIN}#{PENDING}?step=2"))
    assert_equal "#{PENDING}?step=2", state.poll_target
    ["https://elsewhere.example/pending", "//as.example/pending", "/pending#fragment"].each do |location|
      assert_rejection(:invalid_location) { pending(fields: PENDING_FIELDS.merge("Location" => location)) }
    end
    assert_equal PENDING, pending(prior_interval: 5, target: PENDING).poll_target
    assert_rejection(:invalid_location) do
      pending(prior_interval: 5, target: PENDING, fields: PENDING_FIELDS.merge("Location" => "/other"))
    end
  end

  def test_pending_required_fields_are_validated_at_the_boundary
    assert_rejection(:invalid_headers) { pending(fields: PENDING_FIELDS.merge("location" => PENDING)) }
    assert_rejection(:invalid_headers) { pending(fields: PENDING_FIELDS.merge("Location" => [PENDING, PENDING])) }
    assert_rejection(:invalid_cache_control) do
      pending(fields: PENDING_FIELDS.merge("Cache-Control" => 'private="no-store"'))
    end
    assert_rejection(:invalid_interval) { pending(fields: PENDING_FIELDS.merge("Retry-After" => "-1")) }
    assert_rejection(:invalid_pending_body) { pending(body: {"status" => 123}) }
    assert_rejection(:unsupported_requirement) { pending(requirement: "requirement=future-extension") }
  end

  def test_interaction_handoff_is_distinct_from_signed_polling
    header = %(requirement=interaction;url="#{ORIGIN}/interaction";code="A1B2-C3D4";example="a,b")
    state = pending(requirement: header)
    assert_equal :interaction, state.state
    assert_equal "#{ORIGIN}/interaction", state.interaction_url
    assert_equal "A1B2-C3D4", state.interaction_code
    assert_equal PENDING, state.poll_target
    arriving = pending(requirement: header, body: {"status" => "interacting"})
    assert_equal :interacting, arriving.state
    assert_nil arriving.interaction_url
    assert_nil arriving.interaction_code
    assert_rejection(:invalid_interaction) { pending(requirement: header.sub("/interaction", "/interaction?x=1")) }
    assert_rejection(:invalid_interaction) { pending(requirement: header.sub(ORIGIN, "https://unknown.example")) }
    assert_rejection(:invalid_requirement) { pending(requirement: header + ';code="B1B2-C3D4"') }
    assert_rejection(:invalid_requirement) { pending(requirement: "requirement=approval, requirement=approval") }
  end

  def test_claim_names_and_clarification_are_typed_and_bounded
    state = pending(requirement: "requirement=claims", body: {"status" => "pending", "required_claims" => ["email"]})
    assert_equal :claims, state.state
    assert_equal ["email"], state.required_claims
    assert_predicate state.required_claims, :frozen?
    assert_predicate state.required_claims.first, :frozen?
    [["sub"], ["email", "email"], [], [1]].each do |claims|
      assert_rejection(:invalid_required_claims) do
        pending(requirement: "requirement=claims", body: {"status" => "pending", "required_claims" => claims})
      end
    end
    clarification = pending(requirement: "requirement=clarification",
                            body: {"status" => "pending", "clarification" => "Read access?",
                                   "timeout" => 12, "options" => ["read", "none"]})
    assert_equal :clarification, clarification.state
    assert_equal "Read access?", clarification.question
    assert_equal 12, clarification.timeout
    assert_equal ["read", "none"], clarification.options
    assert_nil clarification.clarification_id
    refute_includes PP.pp(clarification, +""), "Read access"
    assert_rejection(:invalid_clarification) do
      pending(requirement: "requirement=clarification", body: {"status" => "pending", "clarification" => []})
    end
  end

  def test_payment_metadata_is_opaque_and_redacted
    header = 'Payment request="do-not-log-this"'
    fields = {"Location" => PENDING, "WWW-Authenticate" => header}
    state = parse(status: 402, headers: fields, body: "opaque payload")
    assert_equal :payment_required, state.state
    assert_equal PENDING, state.poll_target
    assert_equal header, state.payment.headers["www-authenticate"]
    assert_equal "opaque payload", state.payment.body
    assert_predicate state.payment.headers, :frozen?
    refute_includes state.payment.inspect, "do-not-log-this"
    refute_includes PP.pp(state, +""), "opaque payload"
    assert_raises(TypeError) { JSON.generate(state.payment) }
    assert_rejection(:invalid_location) { parse(status: 402, headers: fields.reject { |key| key == "Location" }) }
  end

  def test_poll_backoff_and_terminal_errors_keep_status_separate
    slowdown = parse(status: 429, target: PENDING, prior_interval: 5)
    assert_equal :backoff, slowdown.state
    assert_equal 10, slowdown.retry_after
    assert_equal PENDING, slowdown.poll_target
    assert_equal 20, parse(status: 429, headers: {"Retry-After" => "20"}, target: PENDING, prior_interval: 5).retry_after
    assert_equal :unavailable, parse(status: 429).state
    denied = parse(status: 403, headers: PROBLEM_FIELDS, body: '{"error":"denied","detail":"not for logs"}')
    assert_equal :denied, denied.state
    assert_equal "denied", denied.wire_error
    refute_includes denied.inspect, "not for logs"
    gone = parse(status: 410, headers: PROBLEM_FIELDS, body: '{"error":"invalid_code"}', target: PENDING, prior_interval: 5)
    assert_equal :gone, gone.state
    refute_predicate gone, :pending?
    assert_nil gone.poll_target
    assert_rejection(:invalid_problem) { parse(status: 403, headers: JSON_FIELDS, body: '{"error":"denied"}') }
    assert_rejection(:invalid_problem) { parse(status: 403, headers: PROBLEM_FIELDS, body: '{"error":"denied","status":200}') }
    auth = parse(status: 401, headers: {"Signature-Error" => "error=invalid_signature"}, body: "not JSON")
    assert_equal :authentication_failed, auth.error
    assert_equal "invalid_signature", auth.wire_error
    auth_400 = parse(status: 400, headers: {"Signature-Error" => "error=unknown_key"}, body: "not JSON")
    assert_equal :authentication_failed, auth_400.error
    assert_equal "unknown_key", auth_400.wire_error
  end
end
