# frozen_string_literal: true

require_relative "application"

# Only called by the private socket worker. No public Rack listener or
# identity header. Never try to recover the original target from Rails.
class QuoteEndpoint
  HOST = "shop.example"
  PATH = "/prices/tea"

  def initialize(verifier, app: Rails.application)
    @verifier = verifier
    @app = app
  end

  def call(frame)
    return { status: 405 } unless frame["method"] == "GET"
    target = frame.fetch("target").freeze
    headers = frame.fetch("headers")
    return { status: 400 } unless headers["host"] == HOST && target.partition("?").first == PATH
    return { status: 400 } unless frame["body"] == ""

    result = @verifier.verify_request(method: "GET", authority: HOST, target: target, headers: headers)
    return failure(result) unless result.success?

    dispatch(result, target, "GET")
  end

  private

  def failure(result)
    status = case result.error
             when :key_unavailable, :replay_unavailable, :post_disabled then 503
             when :unsupported_media_type then 415
             when :payload_too_large then 413
             when :unsupported_request then 400
             else 401
             end
    { status: status, headers: result.response_headers }
  end

  def dispatch(result, target, method)
    # Construct a fresh, fixed-route Rack environment after admission. Only
    # application data crosses this boundary. No cookies or proof headers.
    env = {
      "REQUEST_METHOD" => method, "SCRIPT_NAME" => "", "PATH_INFO" => PATH,
      "QUERY_STRING" => target.partition("?").last,
      "SERVER_NAME" => HOST, "SERVER_PORT" => "443", "HTTP_HOST" => HOST,
      "SERVER_PROTOCOL" => "HTTP/1.1", "rack.url_scheme" => "https",
      "rack.input" => StringIO.new("".b), "rack.errors" => $stderr,
      "quote.principal" => [result.issuer, result.agent_id].freeze,
      "quote.target" => target
    }
    env["quote.verified_body"] = result.verified_body if method == "POST"
    status, _, response = @app.call(env)
    bytes = +""
    response.each { |chunk| bytes << chunk }
    { status: status, body: status == 200 ? JSON.parse(bytes) : {} }
  ensure
    response.close if response.respond_to?(:close)
  end
end
