# frozen_string_literal: true

module AAuth
  module ResourceManaged
    # Only verifier-returned principals are authenticated. The application still
    # owns tenant mapping, its business authorization, and policy transactions.
    Principal = Data.define(:issuer, :agent_id, :key_thumbprint, :origin)

    # Return from the trusted session lookup after checking current grant policy.
    # A nil return is denial; malformed results or exceptions fail closed.
    SessionGrant = Data.define(:expires_at)

    class Result
      attr_reader :principal, :error, :response_headers, :verified_body

      def initialize(principal: nil, error: nil, response_headers: {}, verified_body: nil,
                     session: false, interaction: false)
        @principal, @error, @verified_body = principal, error, verified_body
        @response_headers = response_headers.freeze
        @session, @interaction = session, interaction
        freeze
      end
      private_class_method :new

      def success? = error.nil?
      def session? = success? && @session
      def interaction? = success? && @interaction

      def inspect = "#<#{self.class} #{success? ? 'verified' : 'rejected'}>"
      alias_method :to_s, :inspect

      def pretty_print(printer) = printer.text(inspect)
      def encode_with(*) = raise(TypeError, "resource-managed result is not serializable")
      def marshal_dump = raise(TypeError, "resource-managed result is not serializable")
      def as_json(*) = raise(TypeError, "resource-managed result is not serializable")
      def to_json(*) = raise(TypeError, "resource-managed result is not serializable")
    end
  end
end
