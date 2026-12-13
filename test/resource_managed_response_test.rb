# frozen_string_literal: true

require "minitest/autorun"
require "pp"
require "yaml"
require_relative "../lib/aauth/resource_managed/response"

class ResourceManagedResponseTest < Minitest::Test
  Response = AAuth::ResourceManaged::Response
  Code = AAuth::ResourceManaged::InteractionCode
  ORIGIN = "https://resource.example"
  TOKEN = "opaque.session+value/01=="
  CODE = "01AB-CD23"
  REQUIREMENT = %[requirement=interaction;url="#{ORIGIN}/consent";code="#{CODE}"]
  HEADERS = { "Location" => "/pending/id?", "Cache-Control" => "no-store",
              "Retry-After" => "0", "AAuth-Requirement" => REQUIREMENT }.freeze

  def parse(**overrides)
    Response.parse(**{origin: ORIGIN, request_target: "/api/start?item=x%2Fy",
                      status: 202, headers: HEADERS, body: '{"status":"pending"}'}.merge(overrides))
  end

  def test_interaction_and_explicit_poll_target
    response = parse
    assert response.pending?
    assert_equal :interaction, response.state
    assert_equal "/pending/id?", response.poll_target
    assert_equal 0, response.retry_after
    assert_equal "#{ORIGIN}/consent?code=#{CODE}", response.interaction_url
    assert_equal CODE, response.interaction_code
    assert_nil response.session_token
    assert response.frozen?
    assert response.poll_target.frozen?
  end

  def test_stop_prompting_on_interacting_and_keep_polling_on_unknown_status
    response = parse(body: '{"status":"interacting"}')
    assert_equal :interacting, response.state
    assert_nil response.interaction_url
    assert_nil response.interaction_code
    assert_equal :interaction, parse(body: '{"status":"future-status"}').state
  end

  def test_approval_and_ordinary_deferred_response
    response = parse(headers: HEADERS.merge("AAuth-Requirement" => "requirement=approval"))
    assert_equal :approval, response.state
    assert_nil response.interaction_url
    response = parse(headers: { "Location" => "follow?x=a%2Fb", "Cache-Control" => "private, no-store" })
    assert_equal "/api/follow?x=a%2Fb", response.poll_target
    assert_equal 5, response.retry_after
    assert_equal :pending, response.state
  end

  def test_origin_matching_and_distinct_display_only_allowlist
    response = parse(headers: HEADERS.merge("Location" => "https://RESOURCE.example:443/result"))
    assert_equal "/result", response.poll_target
    display = REQUIREMENT.sub(ORIGIN, "https://accounts.example")
    headers = HEADERS.merge("AAuth-Requirement" => display)
    assert_raises(Response::Error) { parse(headers: headers) }
    response = parse(headers: headers, interaction_origins: ["https://accounts.example:443"])
    assert_equal "https://accounts.example/consent?code=#{CODE}", response.interaction_url
    assert_equal "/pending/id?", response.poll_target
  end

  def test_other_origin_and_ambiguous_url_do_not_produce_poll_targets
    ["https://other.example/pending", "https://resource.example:444/pending",
     "//resource.example/pending", "/pending#fragment", "/pending\\segment"].each do |location|
      e = assert_raises(Response::Error) { parse(headers: HEADERS.merge("Location" => location)) }
      assert_equal :invalid_location, e.code
    end
  end

  def test_terminal_and_control_responses
    assert_equal :complete, parse(headers: {}).state
    assert_equal :denied, parse(status: 403, headers: {}).state
    assert_equal :expired, parse(status: 408, headers: {}).state
    gone = parse(status: 410, headers: {}, prior_interval: 5)
    assert_equal :gone, gone.state
    assert_nil gone.poll_target
    backoff = parse(status: 429, headers: {}, prior_interval: 7)
    assert_equal :backoff, backoff.state
    assert_equal 12, backoff.retry_after
    assert_equal "/api/start?item=x%2Fy", backoff.poll_target
    assert_equal 30, parse(status: 429, headers: { "Retry-After" => "30" }, prior_interval: 7).retry_after
    assert_equal 11, parse(status: 503, headers: { "Retry-After" => "11" }, prior_interval: 7).retry_after
    assert_equal :unavailable, parse(status: 503, headers: {}).state
  end

  def test_unsupported_requirement_and_agent_challenge
    response = parse(headers: HEADERS.merge("AAuth-Requirement" => "requirement=unrecognized"))
    assert_equal :unsupported_requirement, response.error
    refute response.pending?
    response = parse(status: 401, headers: { "AAuth-Requirement" => "requirement=agent-token" })
    assert_equal :challenge, response.state
    assert_equal :agent_token_required, response.error
    assert_nil response.required_agent_claims
    response = parse(status: 401, headers: {
      "AAuth-Requirement" => 'requirement=agent-token;agent-claims="https://claims.example/assurance platform"'
    })
    assert_equal ["https://claims.example/assurance", "platform"], response.required_agent_claims
    assert_raises(Response::Error) { parse(headers: { "AAuth-Requirement" => REQUIREMENT }) }
    assert_raises(Response::Error) { parse(headers: HEADERS.merge("AAuth-Requirement" => "requirement=interaction;code=\"#{CODE}\"")) }
  end

  def test_replacement_token_and_secret_redaction
    token = +TOKEN
    response = parse(status: 200, headers: { "AAUTH-ACCESS" => [token] })
    token.replace("different")
    assert_equal TOKEN, response.session_token
    assert response.session_token.frozen?
    refute_includes response.inspect, TOKEN
    refute_includes PP.pp(response, +""), TOKEN
    assert_raises(TypeError) { JSON.generate(response) }
    assert_raises(TypeError) { Marshal.dump(response) }
    assert_raises(TypeError) { YAML.dump(response) }
    interaction = parse
    refute_includes interaction.inspect, CODE
    refute_includes interaction.inspect, interaction.poll_target
    assert_equal TOKEN, parse(status: 429, headers: { "AAuth-Access" => TOKEN }, prior_interval: 7).session_token
  end

  def test_header_and_pending_body_validation
    [
      HEADERS.merge("location" => "/a"),
      HEADERS.merge("AAuth-Access" => [TOKEN, TOKEN]),
      HEADERS.merge("AAuth-Access" => "a, b"),
      HEADERS.merge("Retry-After" => "-1"),
      HEADERS.reject { |key, _| key == "Cache-Control" },
      HEADERS.merge("Cache-Control" => 'ext="a, no-store, b"'),
      HEADERS.merge("AAuth-Requirement" => "requirement=approval, requirement=approval")
    ].each { |headers| assert_raises(Response::Error) { parse(headers: headers) } }
    ["{}", '{"status":"pending","status":"interacting"}'].each do |body|
      assert_raises(Response::Error) { parse(body: body) }
    end
    assert_equal :interaction, parse(headers: HEADERS.merge("AAuth-Requirement" => "#{REQUIREMENT};future=\"a,b;c\"")).state
  end

  def test_interaction_code_uses_crockford_symbols_and_human_input_aliases
    code = Code.generate
    assert_equal 12, code.size
    assert_equal code, Code.normalize(code.downcase)
    assert_equal "011A1B23", Code.normalize("oIlA-lb23")
    assert_nil Code.normalize("0123-456U")
    assert_nil Code.normalize("abcd-efg")
    assert_raises(ArgumentError) { Code.generate(symbols: 7) }
    assert_nil Code.wire_value("oIlA-lb23")
    assert_equal CODE, Code.wire_value(CODE)
  end
end
