# frozen_string_literal: true

require_relative "endpoint"

# This process opts into a single POST route. GET retains its own entry point.
class PostEndpoint < QuoteEndpoint
  def call(frame)
    return { status: 405 } unless frame["method"] == "POST"
    target = frame.fetch("target").freeze
    headers = frame.fetch("headers")
    return { status: 400 } unless headers["host"] == HOST && route?(target, headers)

    result = @verifier.verify_post_request(
      method: "POST", authority: HOST, target: target, headers: headers,
      body: Base64.strict_decode64(frame.fetch("body"))
    )
    return failure(result) unless result.success?

    deliver(result, target)
  end

  private

  def route?(target, _headers)
    target.partition("?").first == PATH
  end

  def deliver(result, target)
    dispatch(result, target, "POST")
  end
end

class PostQuotesController < QuotesController
  def create
    bytes = request.env.fetch("quote.verified_body")
    text = bytes.dup.force_encoding(Encoding::UTF_8)
    return head :bad_request unless text.valid_encoding?

    quote = JSON.parse(text, allow_duplicate_key: false, max_nesting: 4)
    return head :bad_request unless quote.is_a?(Hash) && (quote.keys - %w[quantity name]).empty?
    return head :bad_request if quote.key?("name") && quote["name"] != "茶"

    count = quote["quantity"]
    return head :bad_request unless count.is_a?(Integer) && count.between?(1, 10)

    render json: { total_jpy: 500 * count, sha256: OpenSSL::Digest::SHA256.hexdigest(bytes) }
  rescue JSON::ParserError
    head :bad_request
  end
end

Rails.application.routes.draw do
  post "/prices/tea", to: "post_quotes#create", format: false
end
