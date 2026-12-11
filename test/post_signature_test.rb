# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"
require_relative "support/post_fixture"

class PostSignatureTest < Minitest::Test
  include PostFixture

  def proof(request, verifier: @verifier)
    verifier.send(:verify_post_proof, **request)
  end

  def assert_rejected(code, result)
    assert_instance_of AAuth::Result, result
    assert_equal code, result.error
    refute result.success?
    assert_nil result.agent_id
    assert_nil result.issuer
    refute_respond_to result, :snapshot
    refute_includes result.response_headers.inspect, "test-token"
  end

  def test_valid_private_post_proof_binds_both_fields_without_public_acceptance
    request = signed
    result = proof(request)
    assert_equal ISSUER, result.issuer
    assert_equal AGENT_ID, result.agent_id
    assert_equal BODY.b, result.snapshot.body
    assert_equal OpenSSL::Digest::SHA256.digest(BODY.b), result.body_digest
    assert_equal request.fetch(:target), result.snapshot.target
    assert result.frozen?
    refute_respond_to result, :success?
    assert_includes result.inspect, "replay not checked"
    refute_includes result.inspect, AGENT_ID
    refute_respond_to @verifier, :verify_post_proof
    refute_respond_to @verifier, :verify_post_request
    assert_rejected :unsupported_request, @verifier.verify_request(**request)
  end

  def test_body_fields_are_both_required_in_selected_signature_input
    %w[content-digest content-type].each do |missing|
      result = proof(signed(target: "/orders", components: BASE_COMPONENTS - [missing]))
      assert_rejected :invalid_input, result
      assert_includes result.response_headers.fetch("Signature-Error"), missing
    end
    assert_empty @calls
  end

  def test_signed_content_type_plain_value_is_not_normalized
    request = signed(media_type: "Application/JSON")
    request[:headers]["Content-Type"] = "application/json"
    assert_rejected :invalid_signature, proof(request)
  end

  def test_body_digest_disagreement_fails_before_issuer_access
    request = signed
    request[:body] = BODY.chomp
    assert_rejected :invalid_signature, proof(request)
    assert_empty @calls
  end

  def test_signature_requires_authenticated_confirmation_key
    assert_rejected :invalid_signature, proof(signed(signer: OpenSSL::PKey.generate_key("ED25519")))
  end

  def test_absent_and_explicit_empty_query_have_their_own_valid_coverage
    assert_equal AGENT_ID, proof(signed(target: "/orders")).agent_id
    assert_equal AGENT_ID, proof(signed(target: "/orders?")).agent_id
    assert_rejected :invalid_input, proof(signed(target: "/orders", components: BASE_COMPONENTS + ["@query"]))
  end

  def test_unsigned_challenge_and_partial_header_rejection
    request = signed
    request[:headers] = {"Content-Type" => "application/json"}
    challenge = proof(request)
    assert_rejected :challenge, challenge
    assert_equal "requirement=agent-token", challenge.response_headers.fetch("AAuth-Requirement")
    request[:headers]["Signature"] = "sig=:YWJj:"
    assert_rejected :invalid_signature, proof(request)
    assert_empty @calls
  end

  def test_revocation_remains_part_of_internal_proof
    gate = verifier(revoked: ->(issuer, token_id) { issuer == ISSUER && token_id == "test-token" })
    assert_rejected :revoked_jwt, proof(signed, verifier: gate)
  end
end
