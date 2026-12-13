# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require_relative "discovery"

module AAuth
  module PersonIdentity
    # Internal credential proof only. The Resource must still verify the HTTP
    # signature with this key, enforce the route/replay policy and recheck time.
    class TokenVerifier
      MAX_TOKEN = 8192
      MAX_IDENTIFIER = 255
      WINDOW = 60
      MAX_LIFETIME = 3600
      MAX_TIME = (2**53) - 1
      B64 = /\A[A-Za-z0-9_-]+\z/
      UNSUPPORTED_CLAIMS = %w[scope account mission_s256 upstream_token subagent_token parent_agent].freeze

      class Rejection < StandardError
        attr_reader :code

        def initialize(code)
          @code = code
          super(code.to_s)
        end
      end

      class JsonObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate member" if key?(key)

          super
        end
      end
      private_constant :JsonObject

      class Proof
        attr_reader :issuer, :subject, :key_id, :http_key, :expires_at, :not_before

        def initialize(owner:, issuer:, subject:, token_id:, http_key:, key_id:, expires_at:, not_before:)
          @owner = owner
          @issuer, @subject, @token_id = issuer.freeze, subject.freeze, token_id.freeze
          @http_key, @key_id = http_key.freeze, key_id&.freeze
          @expires_at, @not_before = expires_at, not_before
          freeze
        end
        private_class_method :new

        def inspect = "#<#{self.class} credential only [redacted]>"
        alias_method :to_s, :inspect

        def pretty_print(printer) = printer.text(inspect)
        def to_json(*) = raise(TypeError, "Person Token proof is not serializable")
        def as_json(*) = raise(TypeError, "Person Token proof is not serializable")
        def marshal_dump = raise(TypeError, "Person Token proof is not serializable")
        def encode_with(*) = raise(TypeError, "Person Token proof is not serializable")

        private

        attr_reader :owner, :token_id
      end
      private_constant :Proof

      def initialize(resource_id:, trusted_person_servers:, revocation:, transport: nil,
                     monotonic_clock: nil, clock: nil, fetch_budget: nil, key_resolver: nil)
        unless IssuerKeys.valid_issuer?(resource_id) && revocation.respond_to?(:call) &&
               (clock.nil? || clock.respond_to?(:call))
          raise ArgumentError, "canonical resource_id, revocation callback and valid clock required"
        end

        @resource_id = resource_id.b.freeze
        @clock = clock || -> { Time.now }
        @revocation = revocation
        @owner = Object.new.freeze
        @discovery = key_resolver || Discovery.new(trusted_person_servers:, transport:, monotonic_clock:, fetch_budget:)
        # This separate exact allowlist is checked before any network I/O or key
        # handling. Discovery enforces its own equivalent trust boundary.
        @trusted = trusted_person_servers.map { |issuer| issuer.b.freeze }.uniq.freeze
        freeze
      end

      def verify(compact)
        reject(:invalid_jwt) unless compact.instance_of?(String) && compact.bytesize <= MAX_TOKEN

        wire = compact.b.freeze
        reject(:invalid_jwt) if wire.bytesize > MAX_TOKEN
        parts = wire.split(".", -1)
        reject(:invalid_jwt) unless parts.size == 3

        protected, payload, signature = parts
        header, claims = [protected, payload].map { |encoded| decode_object(encoded) }
        signature = decode_segment(signature, :invalid_jwt)
        unless header["typ"] == "aa-person+jwt" && identifier?(header["kid"]) &&
               !header.key?("crit") && !header.key?("b64") && signature.bytesize == 64 &&
               claims["dwk"] == "aauth-person.json"
          reject(:invalid_jwt)
        end
        reject(:unsupported_algorithm) unless header["alg"] == "Ed25519"

        issuer, subject, audience, jti, issued, expires, not_before = claims.values_at("iss", "sub", "aud", "jti", "iat", "exp", "nbf")
        unless @trusted.include?(issuer) && audience == @resource_id && identifier?(subject) && identifier?(jti) &&
               epoch?(issued) && epoch?(expires) && (expires - issued).between?(1, MAX_LIFETIME) &&
               (!claims.key?("nbf") || (epoch?(not_before) && not_before < expires)) &&
               UNSUPPORTED_CLAIMS.none? { |name| claims.key?(name) }
          reject(:invalid_jwt)
        end
        at = now
        reject(:clock_skew) if issued > at + WINDOW
        check_time(expires, not_before, at)

        confirmation = claims["cnf"]
        reject(:invalid_key) unless confirmation.is_a?(Hash) && confirmation.keys == ["jwk"]

        kid = header.fetch("kid")
        raw = @discovery.resolve(issuer, kid)
        reject(:unknown_key) unless raw

        signing_input = "#{protected}.#{payload}"
        unless ed25519(raw).verify(nil, signature, signing_input)
          rotated = @discovery.resolve(issuer, kid, refresh: true)
          reject(:unknown_key) unless rotated
          reject(:invalid_jwt) unless ed25519(rotated).verify(nil, signature, signing_input)
        end

        jwk = confirmation.fetch("jwk")
        request_key = ed25519(jwk)
        proof = Proof.send(:new, owner: @owner, issuer:, subject:, token_id: jti, http_key: request_key,
                           key_id: jwk["kid"], expires_at: expires, not_before:)
        # Revocation is checked only once a caller proves possession of the
        # HTTP signing key. Still recheck JWT time after discovery and crypto.
        check_time(expires, not_before, now)
        proof
      rescue Discovery::IssuerMissing
        reject(:issuer_missing)
      rescue Discovery::IssuerMismatch
        reject(:issuer_mismatch)
      rescue Discovery::InvalidIssuer
        reject(:invalid_jwt)
      rescue Discovery::Unavailable
        reject(:key_unavailable)
      rescue JSON::ParserError, OpenSSL::OpenSSLError
        reject(:invalid_jwt)
      end

      # Before returning an HTTP identity, call again after proof/replay I/O.
      def recheck_freshness(proof)
        reject(:invalid_jwt) unless proof.instance_of?(Proof) && proof.send(:owner).equal?(@owner)
        check_time(proof.expires_at, proof.not_before, now)
        case revocation_status(proof)
        when :revoked then reject(:revoked_jwt)
        when :active then check_time(proof.expires_at, proof.not_before, now)
        else reject(:revocation_unavailable)
        end
      end

      private

      def revocation_status(proof)
        @revocation.call(proof.issuer, proof.send(:token_id))
      rescue StandardError
        reject(:revocation_unavailable)
      end

      def check_time(expires, not_before, at)
        reject(:expired_jwt) unless expires > at
        reject(:invalid_jwt) if not_before && not_before > at
      end

      def now
        value = @clock.call
        value = value.to_f if value.instance_of?(Time)
        reject(:clock_unavailable) unless (value.instance_of?(Integer) || value.instance_of?(Float)) &&
                                         value.finite? && value.between?(0, MAX_TIME)
        value
      rescue StandardError
        reject(:clock_unavailable)
      end

      def epoch?(value) = value.instance_of?(Integer) && value.between?(0, MAX_TIME)

      def identifier?(value)
        value.instance_of?(String) && value.valid_encoding? && value.bytesize.between?(1, MAX_IDENTIFIER) &&
          !(/[[:cntrl:]]/.match?(value))
      end

      def decode_object(segment)
        json = decode_segment(segment, :invalid_jwt).force_encoding(Encoding::UTF_8)
        reject(:invalid_jwt) unless json.valid_encoding?

        value = JSON.parse(json, object_class: JsonObject, allow_duplicate_key: false, max_nesting: 16)
        reject(:invalid_jwt) unless value.instance_of?(JsonObject)
        value
      end

      def decode_segment(value, error)
        reject(error) unless value.instance_of?(String) && value.ascii_only? && B64.match?(value)
        bytes = Base64.urlsafe_decode64(value)
        reject(error) unless Base64.urlsafe_encode64(bytes, padding: false) == value
        bytes
      rescue ArgumentError
        reject(error)
      end

      def ed25519(jwk)
        reject(:invalid_key) unless jwk.is_a?(Hash)
        reject(:unsupported_algorithm) unless jwk["alg"] == "Ed25519"
        reject(:invalid_key) unless jwk.values_at("kty", "crv") == %w[OKP Ed25519] && !jwk.key?("d") &&
          (!jwk.key?("kid") || identifier?(jwk["kid"])) &&
          (!jwk.key?("use") || jwk["use"] == "sig") &&
          (!jwk.key?("key_ops") || jwk["key_ops"] == ["verify"])

        raw = decode_segment(jwk["x"], :invalid_key)
        reject(:invalid_key) unless raw.bytesize == 32
        spki = OpenSSL::ASN1::Sequence.new([
          OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
          OpenSSL::ASN1::BitString.new(raw)
        ])
        OpenSSL::PKey.read(spki.to_der)
      end

      def reject(code) = raise(Rejection.new(code), cause: nil)
    end
    private_constant :TokenVerifier
  end
end
