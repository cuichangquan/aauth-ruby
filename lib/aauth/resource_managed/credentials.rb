# frozen_string_literal: true

module AAuth
  module ResourceManaged
    # Shared wire grammar for the opaque §6.3 credential.
    module Credentials
      MAX_TOKEN = 4096
      TOKEN68 = /\A[A-Za-z0-9._~+\/-]+=*\z/n

      module_function

      def token(value)
        return unless value.instance_of?(String) && value.bytesize <= MAX_TOKEN

        snapshot = value.b.freeze
        snapshot if snapshot.bytesize <= MAX_TOKEN && TOKEN68.match?(snapshot)
      end

      def authorization(value)
        return unless value.instance_of?(String) && value.bytesize <= MAX_TOKEN + 32

        # RFC 9110 auth-scheme is case-insensitive; credentials are not.
        /\AAAuth +([^ ]+)\z/in.match(value.b)&.then { |match| token(match[1]) }
      end
    end
  end
end
