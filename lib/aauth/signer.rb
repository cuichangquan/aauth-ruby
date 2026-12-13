# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require "securerandom"
require_relative "issuer_keys"
require_relative "request_policy"
require_relative "post_admission"
require_relative "resource_managed/credentials"

module AAuth
  # Creates a signed snapshot. It neither sends requests nor authenticates tokens.
  class Signer
    class Error < StandardError
      attr_reader :code

      def initialize(code)
        @code = code
        super(code.to_s)
      end
    end

    class SignedRequest
      attr_reader :method, :authority, :target, :headers, :body

      def initialize(method:, authority:, target:, headers:, body:)
        @method, @authority, @target, @headers, @body = method, authority, target, headers, body
        freeze
      end
      private_class_method :new

      def inspect = "#<#{self.class} [redacted]>"
      alias_method :to_s, :inspect

      def pretty_print(printer) = printer.text(inspect)

      def as_json(*) = raise(TypeError, "signed request is not serializable")
      def to_json(*) = raise(TypeError, "signed request is not serializable")
      def marshal_dump = raise(TypeError, "signed request is not serializable")
      def encode_with(*) = raise(TypeError, "signed request is not serializable")
    end

    MAX_TOKEN = 8192
    MAX_CREATED = 999_999_999_999_999
    SEGMENT = /\A[A-Za-z0-9_-]+\z/
    TYPE = "application/json"
    private_constant :MAX_TOKEN, :MAX_CREATED, :SEGMENT, :TYPE

    class UniqueObject < Hash
      def []=(key, value)
        raise JSON::ParserError, "duplicate member" if key?(key)

        super
      end
    end
    private_constant :UniqueObject

    def initialize(authority:, private_key:, agent_token:, clock: nil)
      reject(:invalid_authority) unless authority.instance_of?(String)
      @authority = RequestPolicy.canonical_authority(authority)&.freeze
      reject(:invalid_authority) unless @authority
      reject(:invalid_clock) unless clock.nil? || clock.respond_to?(:call)
      @clock = clock || -> { Time.now.to_i }
      @key = private_key
      public_key = signing_public_key
      token, @expires, @not_before = check_token(agent_token, public_key)
      check_token_time(epoch_seconds)
      @signature_key = "sig=jwt;jwt=\"#{token}\"".freeze
      freeze
    end

    def sign_request(method:, target:, body: nil)
      sign_snapshot(method:, target:, body:, resource: false)
    end

    # Creates an exact-wire HTTPS snapshot; never sends or automatically retries.
    def sign_resource_request(method:, target:, session_token: nil, body: nil, interaction: false)
      reject(:invalid_capability) unless interaction.equal?(true) || interaction.equal?(false)
      if !session_token.nil?
        session_token = ResourceManaged::Credentials.token(session_token) || reject(:invalid_session)
      end
      reject(:session_required) if method == "POST" && session_token.nil?

      sign_snapshot(method:, target:, body:, resource: true, session_token:, interaction:)
    end

    private

    def sign_snapshot(method:, target:, body:, resource:, session_token: nil, interaction: false)
      reject(:unsupported_method) unless method.instance_of?(String) && method.bytesize <= 4
      method = method.b.freeze
      reject(:unsupported_method) unless %w[GET POST].include?(method)
      reject(:invalid_target) unless target.instance_of?(String) && target.bytesize <= RequestPolicy::MAX_TARGET

      target = target.b.freeze
      reject(:invalid_target) unless RequestPolicy.valid_target?(target) && !target.start_with?("//")
      body = snapshot_body(method, body)
      path, separator, query = target.partition("?")
      profile = method == "GET" ? RequestPolicy.get_components(query_present: !separator.empty?) :
        RequestPolicy.post_components(query_present: !separator.empty?)
      if resource
        profile = RequestPolicy.resource_components(method:, query_present: !separator.empty?,
                                                    session: !session_token.nil?, capabilities: interaction)
      end
      components = profile.first
      created = epoch_seconds
      check_token_time(created)
      headers = {"signature-key" => @signature_key}
      headers["authorization"] = "AAuth #{session_token}".freeze if session_token
      headers["aauth-capabilities"] = "interaction" if interaction
      if body
        headers["content-type"] = TYPE
        headers["content-digest"] = "sha-256=:#{Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(body))}:".freeze
      end
      values = headers.merge("@method" => method, "@authority" => @authority, "@path" => path,
                             "@query" => "?#{query}")
      params = "(#{components.map { |name| %("#{name}") }.join(" ")});created=#{created};nonce=\"#{nonce}\""
      lines = components.map { |name| %("#{name}": #{values.fetch(name)}) }
      base = (lines << %("@signature-params": #{params})).join("\n")
      headers["signature-input"] = "sig=#{params}".freeze
      headers["signature"] = "sig=:#{Base64.strict_encode64(sign_bytes(base))}:".freeze
      finished = epoch_seconds
      check_token_time(finished)
      reject(:invalid_clock) unless (finished - created).between?(0, 60)
      SignedRequest.send(:new, method: method, authority: @authority, target: target, headers: headers.freeze, body: body)
    end

    public

    def inspect = "#<#{self.class} [redacted]>"
    alias_method :to_s, :inspect

    def pretty_print(printer) = printer.text(inspect)

    def as_json(*) = raise(TypeError, "signer is not serializable")
    def to_json(*) = raise(TypeError, "signer is not serializable")
    def marshal_dump = raise(TypeError, "signer is not serializable")
    def encode_with(*) = raise(TypeError, "signer is not serializable")

    private

    def signing_public_key
      reject(:invalid_private_key) unless @key.instance_of?(OpenSSL::PKey::PKey) && @key.oid == "ED25519"

      # Generic OpenSSL PKey does not expose private? consistently. Use a local
      # non-wire operation to check private-key availability without exporting it.
      probe = "AAuth Ruby local Ed25519 private key check (not an HTTP signature)"
      proof = @key.sign(nil, probe)
      reject(:invalid_private_key) unless proof.bytesize == 64
      bytes = OpenSSL::ASN1.decode(@key.public_to_der).value.fetch(1).value
      reject(:invalid_private_key) unless bytes.bytesize == 32 && @key.verify(nil, proof, probe)
      bytes
    rescue OpenSSL::OpenSSLError, ArgumentError
      reject(:invalid_private_key)
    end

    def check_token(token, public_key)
      reject(:invalid_agent_token) unless token.instance_of?(String) && token.bytesize <= MAX_TOKEN

      token = token.b.freeze
      reject(:invalid_agent_token) if token.bytesize > MAX_TOKEN
      segments = token.split(".", -1)
      reject(:invalid_agent_token) unless segments.size == 3
      encoded_header, encoded_claims, signature = segments.map { |value| decode_segment(value) }
      header, claims = [encoded_header, encoded_claims].map { |value| json_object(value) }
      reject(:invalid_agent_token) unless header["typ"] == "aa-agent+jwt" && header["alg"] == "Ed25519" &&
                                         identifier?(header["kid"]) && signature.bytesize == 64 &&
                                         !header.key?("crit") && !header.key?("b64") &&
                                         claims["dwk"] == "aauth-agent.json" && !claims.key?("aud")
      issuer, subject, id, issued, expires, not_before = claims.values_at("iss", "sub", "jti", "iat", "exp", "nbf")
      reject(:invalid_agent_token) unless IssuerKeys.valid_issuer?(issuer) && identifier?(id) &&
                                         agent_identifier?(subject, issuer) &&
                                         issued.is_a?(Integer) && expires.is_a?(Integer) && issued < expires &&
                                         (!claims.key?("ps") || IssuerKeys.valid_issuer?(claims["ps"])) &&
                                         (!claims.key?("parent_agent") || agent_identifier?(claims["parent_agent"], issuer))
      if claims.key?("nbf")
        valid = (not_before.is_a?(Integer) || not_before.is_a?(Float)) && not_before.finite? && not_before < expires
        reject(:invalid_agent_token) unless valid
      end
      confirmation = claims["cnf"]
      jwk = confirmation["jwk"] if confirmation.is_a?(Hash)
      reject(:invalid_agent_token) unless jwk.is_a?(Hash) &&
                                         jwk.values_at("kty", "crv", "alg") == %w[OKP Ed25519 Ed25519] &&
                                         !jwk.key?("d") &&
                                         (!jwk.key?("kid") || identifier?(jwk["kid"])) &&
                                         (!jwk.key?("use") || jwk["use"] == "sig") &&
                                         (!jwk.key?("key_ops") || jwk["key_ops"] == ["verify"])
      bound = decode_segment(jwk["x"])
      reject(:invalid_agent_token) unless bound.bytesize == 32
      reject(:key_mismatch) unless OpenSSL.fixed_length_secure_compare(bound, public_key)
      [token, expires, not_before]
    rescue JSON::ParserError, ArgumentError
      reject(:invalid_agent_token)
    end

    def agent_identifier?(value, issuer)
      value.is_a?(String) && value.ascii_only? &&
        /\Aaauth:[A-Za-z0-9_.+\-]{1,255}@#{Regexp.escape(issuer.delete_prefix("https://"))}\z/.match?(value)
    end

    def identifier?(value)
      value.is_a?(String) && !value.empty? && value.bytesize <= 255 && !/[[:cntrl:]]/.match?(value)
    end

    def json_object(bytes)
      value = bytes.force_encoding(Encoding::UTF_8)
      reject(:invalid_agent_token) unless value.valid_encoding?

      object = JSON.parse(value, object_class: UniqueObject, allow_duplicate_key: false, max_nesting: 16)
      reject(:invalid_agent_token) unless object.is_a?(Hash)
      object
    end

    def decode_segment(value)
      reject(:invalid_agent_token) unless value.is_a?(String) && value.ascii_only? && SEGMENT.match?(value)

      bytes = Base64.urlsafe_decode64(value)
      reject(:invalid_agent_token) unless Base64.urlsafe_encode64(bytes, padding: false) == value
      bytes
    end

    def snapshot_body(method, body)
      if method == "GET"
        reject(:invalid_body) unless body.nil? || (body.instance_of?(String) && body.empty?)
        return nil
      end
      reject(:invalid_body) unless body.instance_of?(String) && !body.empty?
      limit = PostAdmission::DEFAULT_MAX_BODY_BYTES
      reject(:payload_too_large) if body.bytesize > limit

      copy = body.b.freeze
      reject(:invalid_body) if copy.empty?
      reject(:payload_too_large) if copy.bytesize > limit
      copy
    end

    def epoch_seconds
      value = @clock.call
      reject(:invalid_clock) unless value.is_a?(Integer) && value.between?(0, MAX_CREATED)
      value
    rescue Error
      raise
    rescue StandardError
      reject(:invalid_clock)
    end

    def check_token_time(now)
      reject(:agent_token_not_yet_valid) if @not_before && now < @not_before
      reject(:agent_token_expired) if now >= @expires
    end

    def nonce
      SecureRandom.hex(16)
    rescue StandardError
      reject(:signing_failed)
    end

    def sign_bytes(bytes)
      @key.sign(nil, bytes)
    rescue OpenSSL::OpenSSLError
      reject(:signing_failed)
    end

    def reject(code) = raise(Error.new(code), cause: nil)
  end
end
