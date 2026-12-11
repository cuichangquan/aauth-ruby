# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"
require_relative "../lib/aauth/post_admission"

class PostAdmissionTest < Minitest::Test
  Admission = AAuth.const_get(:PostAdmission)
  Rejection = Admission::Rejection

  def prepare(**options)
    Admission.prepare(**{method: "POST", authority: "Shop.example:443",
                         target: "/tea?tag=A%20B&tag=C", headers: {"Content-Type" => "application/json"},
                         body: %({"tea": "玉露"}\n)}.merge(options))
  end

  def error(code, **options)
    rejection = assert_raises(Rejection) { prepare(**options) }
    assert_equal code, rejection.code
    assert_equal code.to_s, rejection.message
  end

  def test_snapshots_are_owned_binary_and_frozen
    body = +%({"tea": "玉露"}\n)
    target = +"/tea?tag=A%20B&tag=C"
    media = +" Application/JSON\t"
    digest = +"sha-256=:YWJj:"
    input = prepare(body: body, target: target,
                    headers: {"Content-Type" => media, "Content-Digest" => digest, "Other" => "ignored"})
    body.clear
    target.clear
    media.clear
    digest.clear
    assert_equal %({"tea": "玉露"}\n).b, input.body
    assert_equal Encoding::BINARY, input.body.encoding
    assert_equal "/tea?tag=A%20B&tag=C", input.target
    assert_equal "shop.example", input.authority
    assert_equal({"content-type" => " Application/JSON\t", "content-digest" => "sha-256=:YWJj:"}, input.headers)
    assert [input, input.body, input.target, input.authority, input.headers, *input.headers.keys,
            *input.headers.values, input.required_components, *input.required_components].all?(&:frozen?)
    assert_includes input.inspect, "unauthenticated"
    refute_includes input.inspect, "tea"
    refute_includes input.inspect, "YWJj"
  end

  def test_bounds_body_by_octets_and_configuration
    assert_equal 3, prepare(body: "茶", max_body_bytes: 3).body.bytesize
    error(:payload_too_large, body: "茶", max_body_bytes: 2)
    assert_equal 65_536, prepare(body: "a" * 65_536).body.bytesize
    error(:payload_too_large, body: "a" * 65_537)
    [0, 1_048_577, "9"].each do |invalid|
      assert_raises(ArgumentError) { prepare(max_body_bytes: invalid) }
    end
  end

  def test_admission_enforces_method_target_and_body_shape
    error(:unsupported_request, method: "GET")
    error(:unsupported_request, target: "/tea#fragment")
    error(:unsupported_request, target: "/" + ("a" * 8192))
    error(:unsupported_request, authority: "shop.example:0")
    error(:unsupported_request, body: nil)
    error(:unsupported_request, body: "")
    error(:unsupported_request, body: ["not a String"])
  end

  def test_media_and_body_field_limits
    assert_empty prepare(headers: {}).headers # challenge/coverage policy follows later
    error(:unsupported_media_type, headers: {"Content-Type" => "application/json; charset=utf-8"})
    error(:unsupported_media_type, headers: {"Content-Type" => "text/plain"})
    error(:unsupported_media_type, headers: {"Content-Encoding" => "identity"})
    error(:invalid_input, headers: {"Trailer" => "Content-Digest"})
    error(:invalid_input, headers: {"Content-Digest" => "a" * 257})
    assert_equal 256, prepare(headers: {"Content-Digest" => "a" * 256}).headers.fetch("content-digest").bytesize
  end

  def test_singleton_and_ascii_header_input_contract
    error(:invalid_input, headers: {"Content-Type" => "application/json", "content-type" => "application/json"})
    error(:invalid_input, headers: {"Content-Digest" => ["sha-256"]})
    error(:invalid_input, headers: {"Content-Digest" => "value\n"})
    error(:invalid_input, headers: {"Signature" => "a" * 16_385})
    assert_equal 16_384, prepare(headers: {"Signature" => "a" * 16_384}).headers.fetch("signature").bytesize
    error(:invalid_input, headers: (1..257).to_h { |i| ["X-#{i}", "test"] })
  end

  def test_fixed_post_coverage_distinguishes_delimiter_presence
    absent = prepare(target: "/tea")
    empty = prepare(target: "/tea?")
    refute_includes absent.allowed_components, "@query"
    assert_includes empty.required_components, "@query"
    assert_equal empty.required_components, empty.allowed_components
    assert_equal absent.required_components, absent.allowed_components
    assert_equal %w[content-digest content-type], empty.required_components.last(2)
  end

  def test_public_verification_has_no_post_success_path
    calls = []
    verifier = AAuth::Verifier.new(trusted_issuers: ["https://provider.example"],
                                   transport: ->(url) { calls << url })
    refute_respond_to verifier, :verify_post_request
    result = verifier.verify_request(method: "POST", authority: "shop.example", target: "/tea",
                                     headers: {"Content-Type" => "application/json"}, body: '{"tea":1}')
    assert_equal :unsupported_request, result.error
    refute result.success?
    assert_nil result.issuer
    assert_nil result.agent_id
    assert_empty calls
  end
end
