# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"
require_relative "../lib/aauth/post_admission"

class PostBodyIntegrityTest < Minitest::Test
  Admission = AAuth.const_get(:PostAdmission)
  Integrity = AAuth.const_get(:PostBodyIntegrity)

  # RFC 9530 Appendix B.1: 19 octets, including the space and final LF.
  BODY = "{\"hello\": \"world\"}\n"
  HASH = "RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg="
  FIELD = "sha-256=:#{HASH}:".freeze

  def snapshot(body: BODY, headers: {"Content-Type" => "application/json", "Content-Digest" => FIELD})
    Admission.prepare(method: "POST", authority: "shop.example", target: "/orders?",
                      body: body, headers: headers)
  end

  def assert_invalid(body: BODY, field:)
    err = assert_raises(Integrity::Rejection) do
      snapshot(body: body, headers: {"Content-Type" => "application/json", "Content-Digest" => field})
        .check_body_integrity
    end
    assert_equal :invalid_signature, err.code
    assert_nil err.required_input
    assert_equal "invalid_signature", err.message
  end

  def test_rfc_known_answer_and_plain_signature_field_values
    match = snapshot(headers: {"Content-Type" => "\tApplication/JSON \t",
                               "Content-Digest" => " \t#{FIELD}\t "}).check_body_integrity
    assert_equal Base64.strict_decode64(HASH), match.digest
    assert_equal Encoding::BINARY, match.digest.encoding
    assert_equal({"content-digest" => FIELD, "content-type" => "Application/JSON"}, match.component_values)
    assert [match, match.digest, match.component_values, *match.component_values.values].all?(&:frozen?)
    refute_includes match.inspect, HASH
    refute_includes match.inspect, "hello"
  end

  def test_input_lifetime_and_exact_snapshot_bytes
    body = +BODY
    original_header = +FIELD
    owned = snapshot(body: body, headers: {"Content-Type" => "application/json", "Content-Digest" => original_header})
    body.clear
    original_header.clear
    assert_equal Base64.strict_decode64(HASH), owned.check_body_integrity.digest
    assert_invalid(body: BODY.chomp, field: FIELD)
    assert_invalid(body: %({"hello":"world"}\n), field: FIELD)
  end

  def test_utf8_payload_hashes_encoding_independent_raw_bytes
    body = %({"tea":"玉露"}\n)
    digest = OpenSSL::Digest::SHA256.digest(body.b)
    field = "sha-256=:#{Base64.strict_encode64(digest)}:"
    assert_equal digest, snapshot(body: body, headers: {"Content-Type" => "application/json", "Content-Digest" => field})
                            .check_body_integrity.digest
  end

  def test_missing_body_fields_are_coverage_inputs
    [{"Content-Type" => "application/json"}, {"Content-Digest" => FIELD}, {}].each do |headers|
      err = assert_raises(Integrity::Rejection) { snapshot(headers: headers).check_body_integrity }
      assert_equal :invalid_input, err.code
      assert_equal %w[@method @authority @path signature-key @query content-digest content-type], err.required_input
    end
  end

  def test_only_one_padded_sha256_byte_sequence_is_supported
    [
      "", "sha-512=:#{HASH}:", FIELD + ";x", "#{FIELD}, #{FIELD}", "#{FIELD}, sha-512=:YWJj:",
      "sha-256=\"#{HASH}\"", "sha-256=:YWJj:", "sha-256=:#{HASH.delete_suffix('=')}:",
      "sha-256=:#{HASH[0...-2]}h=:", "sha-256=:#{HASH} :"
    ].each { |field| assert_invalid(field: field) }
  end

  def test_public_post_path_remains_closed
    verifier = AAuth::Verifier.new(trusted_issuers: ["https://provider.example"])
    refute_respond_to verifier, :verify_post_request
    result = verifier.verify_request(method: "POST", authority: "shop.example", target: "/orders?",
                                     headers: {"Content-Type" => "application/json", "Content-Digest" => FIELD},
                                     body: BODY)
    refute result.success?
    assert_equal :unsupported_request, result.error
    assert_nil result.agent_id
  end
end
