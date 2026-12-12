# frozen_string_literal: true

ENV["RAILS_ENV"] = "test"
gem "rack", "3.2.7"
gem "regexp_parser", "2.13.1"
gem "agent2agent", "2.0.0"
require "action_controller/railtie"
require "a2a-rails"

# Use only the local A2A runtime. The application controls the one allowed
# transport and maps verified identities to opaque, stable Task owners.
A2A::Rails.configure do |config|
  config.server_enabled = false
  config.agent = "TeaAgent"
  config.public_base_url = "https://shop.example"
  config.logger = Logger.new(nil)
end

class TeaAgent < A2A::Rails::Agent
  name "Tea prices"
  description "Quote tea by the bag"
  version "1.0.0"

  skill :quote, description: "Ask for quantity and quote a price", tags: ["tea"],
        handler: lambda { |message:, context:|
          quantity = message.dig(:parts, 0, :text)
          if context.fetch(:history).length == 1 || !/\A(?:[1-9]|10)\z/.match?(quantity.to_s)
            A2A::Rails::InputRequired.new("How many bags (1-10)?")
          else
            "#{500 * Integer(quantity, 10)} JPY"
          end
        }
end

require_relative "post_endpoint"

class TaskEndpoint < PostEndpoint
  OWNERS = {
    ["https://provider.example", "aauth:buyer@provider.example"] => "buyer",
    ["https://provider.example", "aauth:viewer@provider.example"] => "viewer"
  }.freeze
  VERSION = "1.0"
  ORIGIN = "https://shop.example"

  private

  def route?(target, headers)
    target == "/a2a" && headers["a2a-version"] == VERSION
  end

  def deliver(result, target)
    owner = OWNERS[[result.issuer, result.agent_id]]
    return { status: 403 } unless owner

    bytes = result.verified_body
    text = bytes.dup.force_encoding(Encoding::UTF_8)
    return { status: 400 } unless text.valid_encoding?

    # Refuse ambiguous JSON before the pinned protocol adapter reads the
    # original bytes. The adapter owns JSON-RPC validation and Task state.
    JSON.parse(text, allow_duplicate_key: false, max_nesting: 32)
    env = {
      "REQUEST_METHOD" => "POST", "SCRIPT_NAME" => "", "PATH_INFO" => target,
      "QUERY_STRING" => "", "SERVER_NAME" => HOST, "HTTP_HOST" => HOST,
      "SERVER_PORT" => "443", "SERVER_PROTOCOL" => "HTTP/1.1",
      "rack.url_scheme" => "https", "rack.errors" => $stderr,
      "CONTENT_TYPE" => "application/json", "CONTENT_LENGTH" => bytes.bytesize.to_s,
      "rack.input" => StringIO.new(bytes), "HTTP_A2A_VERSION" => VERSION
    }
    status, headers, response = @app.call(env: env, request_base_url: ORIGIN, principal_id: owner)
    payload = +""
    response.each { |chunk| payload << chunk }
    { status: status, headers: { "A2A-Version" => headers.fetch("a2a-version") }, body: JSON.parse(payload) }
  rescue JSON::ParserError
    { status: 400 }
  ensure
    response.close if response.respond_to?(:close)
  end
end
