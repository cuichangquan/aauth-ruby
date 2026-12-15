# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require_relative "../issuer_keys"
require_relative "../person_identity/discovery"

module AAuth
  module PSAuthorization
    # Internal JWT proofs. A proof is not a verified HTTP request, a host
    # authorization decision, consent, or authority to execute an operation.
    class Token
      COMMON = %w[iss aud dwk sub jti iat exp nbf].freeze
      PROFILES = {
        person: ["aa-person+jwt", "aauth-person.json", %w[cnf].freeze, 3600].freeze,
        resource: ["aa-resource+jwt", "aauth-resource.json", %w[ps presented_jti agent_jkt scope].freeze, 300].freeze,
        auth: ["aa-auth+jwt", "aauth-person.json", %w[ps cnf scope].freeze, 3600].freeze,
        federated_resource: ["aa-resource+jwt", "aauth-resource.json", %w[ps presented_jti agent_jkt scope].freeze, 300].freeze,
        federated_auth: ["aa-auth+jwt", "aauth-access.json", %w[ps cnf scope].freeze, 3600].freeze,
        federated_agent: ["aa-agent+jwt", "aauth-agent.json", %w[ps cnf].freeze, nil].freeze
      }.freeze
      MAX_BYTES = 8192
      MAX_TIME = (2**53) - 1
      MAX_SCOPE_BYTES = 512
      CLOCK_WINDOW = 60
      private_constant :COMMON, :PROFILES, :MAX_BYTES, :MAX_TIME, :MAX_SCOPE_BYTES, :CLOCK_WINDOW

      class Rejected < StandardError
        attr_reader :code

        def initialize(code)
          @code = code
          super(code.to_s)
        end
      end

      module Redacted
        def inspect = "#<#{self.class} [redacted]>"
        alias_method :to_s, :inspect
        def pretty_print(printer) = printer.text(inspect)
        def to_json(*) = raise(TypeError, "proof is not serializable")
        def as_json(*) = raise(TypeError, "proof is not serializable")
        def marshal_dump = raise(TypeError, "proof is not serializable")
        def encode_with(*) = raise(TypeError, "proof is not serializable")
      end

      class StrictObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate member" if key?(key)

          super
        end
      end

      class Proof
        include Redacted
        attr_reader :kind, :issuer, :audience, :ps, :subject, :jti, :expires_at,
                    :not_before, :key, :key_id, :thumbprint, :presented_jti, :scopes

        def initialize(kind:, claims:, key:, thumbprint:, scopes:, key_id:)
          @kind = kind
          @issuer, @audience, @subject, @jti, @presented_jti =
            claims.values_at("iss", "aud", "sub", "jti", "presented_jti").map(&:freeze)
          @ps = (claims["ps"] || @issuer).freeze
          @expires_at, @not_before = claims.values_at("exp", "nbf")
          @key, @key_id, @thumbprint, @scopes = key&.freeze, key_id&.freeze, thumbprint.freeze, scopes
          freeze
        end
        private_class_method :new

        def initialize_copy(*) = raise(TypeError, "proof is not copyable")
      end
      private_constant :StrictObject, :Proof

      class << self
        def verify(compact, kind:, issuer:, audience:, resolver:, clock:, person_server: nil)
          typ, dwk, extra, ttl = PROFILES.fetch(kind)
          agent = kind == :federated_agent
          federated = %i[federated_resource federated_auth federated_agent].include?(kind)
          reject(:invalid_jwt) unless IssuerKeys.valid_issuer?(issuer) &&
            (agent ? audience.nil? : IssuerKeys.valid_issuer?(audience)) &&
            (!federated || IssuerKeys.valid_issuer?(person_server))
          reject(:invalid_jwt) unless compact.instance_of?(String) && compact.bytesize.between?(1, MAX_BYTES)

          wire = compact.b.freeze
          reject(:invalid_jwt) if wire.bytesize > MAX_BYTES
          parts = wire.split(".", -1)
          reject(:invalid_jwt) unless parts.size == 3

          head, payload, signature = parts
          header, claims = [head, payload].map { |part| decode_object(part) }
          reject(:invalid_jwt) unless (header.keys - %w[typ alg kid]).empty? &&
            header["typ"] == typ && identifier?(header["kid"]) && claims["dwk"] == dwk &&
            claims["iss"] == issuer && (agent ? !claims.key?("aud") : claims["aud"] == audience) &&
            (!federated || claims["ps"] == person_server) && (claims.keys - COMMON - extra).empty?
          reject(:unsupported_algorithm) unless header["alg"] == "Ed25519"

          signature = decode(signature, :invalid_jwt)
          reject(:invalid_jwt) unless signature.bytesize == 64
          reject(:invalid_jwt) unless identifier?(claims["sub"]) && identifier?(claims["jti"])
          if agent
            domain = Regexp.escape(issuer.delete_prefix("https://"))
            reject(:invalid_jwt) unless /\Aaauth:[A-Za-z0-9_.+\-]{1,255}@#{domain}\z/.match?(claims["sub"])
          end
          issued, expires, not_before = claims.values_at("iat", "exp", "nbf")
          timestamp = now(clock)
          reject(:invalid_jwt) unless epoch?(issued) && epoch?(expires) &&
            expires > issued && (!ttl || expires - issued <= ttl) &&
            (!claims.key?("nbf") || (epoch?(not_before) && not_before < expires))
          reject(:clock_skew) if issued > timestamp + CLOCK_WINDOW
          check_time(expires, not_before, timestamp)

          key, key_id, thumbprint, scopes = extract_kind(kind, claims, issuer, audience, person_server)
          signing_key = resolve(resolver, issuer, header.fetch("kid"))
          reject(:invalid_jwt) unless signing_key.verify(nil, signature, "#{head}.#{payload}")

          check_time(expires, not_before, now(clock))
          proof_kind = {federated_resource: :resource, federated_auth: :auth, federated_agent: :agent}.fetch(kind, kind)
          Proof.send(:new, kind: proof_kind, claims:, key:, key_id:, thumbprint:, scopes:)
        rescue JSON::ParserError, OpenSSL::OpenSSLError
          reject(:invalid_jwt)
        end

        def request_kind(compact)
          reject(:invalid_jwt) unless compact.instance_of?(String) && compact.bytesize.between?(1, MAX_BYTES)
          parts = compact.b.freeze.split(".", -1)
          reject(:invalid_jwt) unless parts.size == 3
          case decode_object(parts.first)["typ"]
          when "aa-person+jwt" then :person
          when "aa-auth+jwt" then :auth
          when "aa-agent+jwt" then :agent
          else reject(:invalid_jwt)
          end
        rescue JSON::ParserError
          reject(:invalid_jwt)
        end

        def scope_list(value)
          reject(:invalid_scope) unless value.instance_of?(String) && value.ascii_only? &&
            value.bytesize.between?(1, MAX_SCOPE_BYTES)
          list = value.split(/ /, -1)
          reject(:invalid_scope) unless list.size <= 32 && list.uniq == list &&
            list.all? { |scope| scope.bytesize <= 96 && /\A[\x21\x23-\x5B\x5D-\x7E]+\z/.match?(scope) }

          list.each(&:freeze).freeze
        end

        # Only call on independently verified proofs. This validates their
        # relationship, not the signing HTTP request or live revocation.
        def bind_presentation(challenge, presented)
          reject(:invalid_resource_token) unless challenge.instance_of?(Proof) &&
            presented.instance_of?(Proof) && challenge.kind == :resource &&
            %i[person auth].include?(presented.kind) && challenge.issuer == presented.audience &&
            challenge.audience == presented.ps && challenge.ps == presented.ps &&
            challenge.subject == presented.subject && challenge.presented_jti == presented.jti &&
            challenge.thumbprint == presented.thumbprint
          true
        end

        # Agent-side acceptance after the grant has independently verified.
        # The host authenticates the PS response and passes the already
        # verified issuing Agent Token lifetime from the exact exchange.
        def bind_grant(grant, challenge:, presented:, agent_expires_at:)
          bind_presentation(challenge, presented)
          reject(:invalid_grant) unless grant.instance_of?(Proof) && grant.kind == :auth &&
            grant.issuer == challenge.ps && grant.audience == challenge.issuer &&
            grant.subject == challenge.subject && grant.thumbprint == challenge.thumbprint &&
            epoch?(agent_expires_at) && grant.expires_at <= agent_expires_at &&
            grant.expires_at <= presented.expires_at &&
            (grant.scopes - challenge.scopes).empty?
          true
        end

        def federation_issuer(compact)
          reject(:invalid_jwt) unless compact.instance_of?(String) && compact.bytesize.between?(1, MAX_BYTES)
          parts = compact.b.freeze.split(".", -1)
          reject(:invalid_jwt) unless parts.size == 3
          candidate = decode_object(parts[1])["iss"]
          reject(:invalid_jwt) unless IssuerKeys.valid_issuer?(candidate)
          candidate
        rescue JSON::ParserError
          reject(:invalid_jwt)
        end

        def bind_federated_presentation(challenge, presented, person_server:, access_server:)
          reject(:invalid_resource_token) unless challenge.instance_of?(Proof) &&
            presented.instance_of?(Proof) && challenge.kind == :resource &&
            ((presented.kind == :person && presented.issuer == person_server) ||
             (presented.kind == :auth && presented.issuer == access_server)) &&
            challenge.issuer == presented.audience && challenge.audience == access_server &&
            challenge.ps == person_server && presented.ps == person_server &&
            challenge.subject == presented.subject && challenge.presented_jti == presented.jti &&
            challenge.thumbprint == presented.thumbprint
          true
        end

        def bind_federated_grant(grant, challenge:, presented:, agent_expires_at:, person_server:, access_server:)
          bind_federated_presentation(challenge, presented, person_server:, access_server:)
          reject(:invalid_grant) unless grant.instance_of?(Proof) && grant.kind == :auth &&
            grant.issuer == access_server && grant.ps == person_server &&
            grant.audience == challenge.issuer && grant.subject == challenge.subject &&
            grant.thumbprint == challenge.thumbprint && epoch?(agent_expires_at) &&
            grant.expires_at <= agent_expires_at && grant.expires_at <= presented.expires_at &&
            (grant.scopes - challenge.scopes).empty?
          true
        end

        def recheck(proof, clock:)
          check_time(proof.expires_at, proof.not_before, now(clock))
        end

        private

        def resolve(resolver, issuer, kid)
          jwk = resolver.call(issuer, kid)
          reject(:unknown_key) if jwk.nil?
          reject(:invalid_key) unless jwk.is_a?(Hash) && jwk["kid"] == kid

          ed_key(jwk).first
        rescue Rejected
          raise
        rescue PersonIdentity::Discovery::IssuerMissing
          reject(:issuer_missing)
        rescue PersonIdentity::Discovery::IssuerMismatch
          reject(:issuer_mismatch)
        rescue PersonIdentity::Discovery::InvalidIssuer
          reject(:invalid_jwt)
        rescue StandardError
          reject(:key_unavailable)
        end

        def extract_kind(kind, claims, issuer, audience, person_server)
          if %i[resource federated_resource].include?(kind)
            reject(:invalid_jwt) unless claims["ps"] == (kind == :resource ? audience : person_server) && identifier?(claims["presented_jti"])
            raw = decode(claims["agent_jkt"], :invalid_key)
            reject(:invalid_key) unless raw.bytesize == 32

            return [nil, nil, claims["agent_jkt"], scope_list(claims["scope"])]
          end
          reject(:invalid_jwt) if kind == :auth && claims["ps"] != issuer
          confirmation = claims["cnf"]
          reject(:invalid_key) unless confirmation.is_a?(Hash) && confirmation.keys == ["jwk"]
          jwk = confirmation.fetch("jwk")
          key, x = ed_key(jwk)
          canonical = JSON.generate("crv" => "Ed25519", "kty" => "OKP", "x" => x)
          [key, jwk["kid"], Base64.urlsafe_encode64(OpenSSL::Digest::SHA256.digest(canonical), padding: false),
           %i[auth federated_auth].include?(kind) ? scope_list(claims["scope"]) : [].freeze]
        end

        def ed_key(jwk)
          reject(:invalid_key) unless jwk.is_a?(Hash) && jwk.values_at("kty", "crv") == %w[OKP Ed25519] &&
            !jwk.key?("d") && (!jwk.key?("kid") || identifier?(jwk["kid"])) &&
            (!jwk.key?("use") || jwk["use"] == "sig") &&
            (!jwk.key?("key_ops") || jwk["key_ops"] == ["verify"])
          reject(:unsupported_algorithm) unless jwk["alg"] == "Ed25519"
          x = jwk["x"]
          raw = decode(x, :invalid_key)
          reject(:invalid_key) unless raw.bytesize == 32

          spki = OpenSSL::ASN1::Sequence.new([
            OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
            OpenSSL::ASN1::BitString.new(raw)
          ])
          [OpenSSL::PKey.read(spki.to_der), x]
        end

        def decode_object(part)
          json = decode(part, :invalid_jwt).force_encoding(Encoding::UTF_8)
          reject(:invalid_jwt) unless json.valid_encoding?
          object = JSON.parse(json, object_class: StrictObject, allow_duplicate_key: false, max_nesting: 16)
          reject(:invalid_jwt) unless object.instance_of?(StrictObject)

          object
        end

        def decode(part, error)
          reject(error) unless part.instance_of?(String) && part.ascii_only? && /\A[A-Za-z0-9_-]+\z/.match?(part)

          bytes = Base64.urlsafe_decode64(part)
          reject(error) unless Base64.urlsafe_encode64(bytes, padding: false) == part
          bytes
        rescue ArgumentError
          reject(error)
        end

        def identifier?(value)
          value.instance_of?(String) && value.valid_encoding? && value.bytesize.between?(1, 255) &&
            !(/[[:cntrl:]]/.match?(value))
        end

        def epoch?(value) = value.instance_of?(Integer) && value.between?(0, MAX_TIME)

        def now(clock)
          value = clock.call
          value = value.to_f if value.instance_of?(Time)
          reject(:clock_unavailable) unless (value.instance_of?(Integer) || value.instance_of?(Float)) &&
            value.finite? && value.between?(0, MAX_TIME)
          value
        rescue StandardError
          reject(:clock_unavailable)
        end

        def check_time(expires, not_before, timestamp)
          reject(:expired_jwt) unless timestamp < expires
          reject(:invalid_jwt) if not_before && timestamp < not_before
        end

        def reject(code) = raise(Rejected.new(code), cause: nil)
      end
    end
    private_constant :Token
  end
end
