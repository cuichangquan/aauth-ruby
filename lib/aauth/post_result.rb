# frozen_string_literal: true

module AAuth
  # A verified request is not authorization to perform its operation.
  # Use only verifier-returned results and explicit readers; don't serialize.
  class PostResult
    attr_reader :error, :response_headers, :issuer, :agent_id, :verified_body, :content_type

    def initialize(error:, response_headers:, issuer: nil, agent_id: nil, verified_body: nil)
      @error = error
      @response_headers = response_headers
      unless error
        @issuer = issuer
        @agent_id = agent_id
        @verified_body = verified_body
        @content_type = "application/json"
      end
      freeze
    end

    def success? = error.nil?

    def inspect = "#<#{self.class} #{success? ? 'verified' : "rejected (#{error})"}>"
    alias_method :to_s, :inspect

    def pretty_print(printer) = printer.text(inspect)

    def encode_with(*) = raise(TypeError, "AAuth::PostResult is not serializable")
    def marshal_dump = raise(TypeError, "AAuth::PostResult is not serializable")
    def as_json(*) = raise(TypeError, "AAuth::PostResult is not serializable")
    def to_json(*) = raise(TypeError, "AAuth::PostResult is not serializable")
  end
end
