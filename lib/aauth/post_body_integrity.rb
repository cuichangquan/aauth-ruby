# frozen_string_literal: true

require "base64"
require "openssl"

module AAuth
  # Internal digest check for an admitted request. This does not authenticate a
  # signature, authorize an operation or claim the replay slot.
  module PostBodyIntegrity
    CONTENT_DIGEST = /\Asha-256=:([A-Za-z0-9+\/]{43}=):\z/n
    LEADING_OWS = /\A[ \t]*/
    TRAILING_OWS = /[ \t]*\z/

    class Rejection < StandardError
      attr_reader :code, :required_input

      def initialize(code, required_input: nil)
        @code = code
        @required_input = required_input
        super(code.to_s)
      end
    end

    class Match
      attr_reader :digest, :component_values

      def initialize(digest:, component_values:)
        @digest = digest.freeze
        @component_values = component_values.freeze
        freeze
      end

      def inspect = "#<#{self.class} body digest matched; signature not verified>"
      alias_method :to_s, :inspect
    end
    private_constant :Match

    module_function

    # Called via the internal Snapshot after intake; the future proof path
    # must validate the selected signature's coverage before using the result.
    def check(snapshot)
      fields = snapshot.headers
      unless fields.key?("content-digest") && fields.key?("content-type")
        raise Rejection.new(:invalid_input, required_input: snapshot.required_components)
      end

      digest_field = field_value(fields.fetch("content-digest"))
      content_type = field_value(fields.fetch("content-type"))
      encoded = CONTENT_DIGEST.match(digest_field)&.[](1)
      raise Rejection.new(:invalid_signature) unless encoded

      expected = decode_digest(encoded)
      actual = OpenSSL::Digest::SHA256.digest(snapshot.body)
      raise Rejection.new(:invalid_signature) unless OpenSSL.fixed_length_secure_compare(expected, actual)

      # Preserve RFC 9421 plain field values: no digest reserialization or
      # media-type lowercasing. Return the computed digest for the replay key.
      Match.new(digest: actual, component_values: {"content-digest" => digest_field, "content-type" => content_type})
    end

    def decode_digest(encoded)
      bytes = Base64.strict_decode64(encoded)
      unless bytes.bytesize == 32 && Base64.strict_encode64(bytes) == encoded
        raise Rejection.new(:invalid_signature)
      end
      bytes
    rescue ArgumentError
      raise Rejection.new(:invalid_signature), cause: nil
    end

    def field_value(value)
      value.sub(LEADING_OWS, "").sub(TRAILING_OWS, "").freeze
    end
    private_class_method :decode_digest, :field_value
  end
  private_constant :PostBodyIntegrity
end
