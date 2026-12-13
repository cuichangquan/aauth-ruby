# frozen_string_literal: true

require "base64"
require "fast/sfv"
require "json"
require "openssl"
require_relative "issuer_keys"
require_relative "request_policy"
require_relative "post_admission"
require_relative "post_replay_gate"
require_relative "post_profile"
require_relative "post_result"
require_relative "resource_managed/verification"

module AAuth
  Result = Data.define(:issuer, :agent_id, :error, :response_headers) do
    def success? = error.nil?
  end

  # Verifies a deliberately narrow HTTPS Agent Identity Access request profile.
  class Verifier
    include ResourceManaged.const_get(:Verification, false)

    CREDENTIAL_FIELDS = %w[signature-key signature-input signature].freeze
    COMPONENTS = RequestPolicy::CORE
    B64URL = /\A[A-Za-z0-9_-]+\z/
    HOST_LABEL = RequestPolicy::HOST_LABEL
    TARGET = RequestPolicy::TARGET
    SF_STRING_LITERAL = /"(?:[^"\\]|\\["\\])*"/
    WINDOW = 60
    MAX_TARGET = RequestPolicy::MAX_TARGET
    MAX_FIELD = 16_384
    MAX_TOKEN = 8192
    EMPTY = {}.freeze

    class Rejection < StandardError
      attr_reader :code, :required

      def initialize(code, required = nil)
        @code = code
        @required = required
        super(code.to_s)
      end
    end
    private_constant :Rejection

    # Internal cryptographic proof only, not a POST admission decision.
    # The public API must not return this object or its body before replay checks.
    class PostProof
      attr_reader :issuer, :agent_id, :snapshot, :body_digest, :confirmation_thumbprint,
                  :signature_params, :token_expires, :token_not_before, :token_id

      def initialize(issuer:, agent_id:, snapshot:, body_digest:, key:, params:, token_expires:, token_not_before:, token_id:)
        @issuer = issuer
        @agent_id = agent_id
        @snapshot = snapshot
        @body_digest = body_digest
        @signature_params = params.slice("created", "expires", "nonce").transform_values do |value|
          value.is_a?(String) ? value.dup.freeze : value
        end.freeze
        @token_expires = token_expires
        @token_not_before = token_not_before
        @token_id = token_id
        @confirmation_thumbprint = Verifier.send(:confirmation_thumbprint, key)
        freeze
      end

      def inspect = "#<#{self.class} replay not checked>"
      alias_method :to_s, :inspect
    end
    private_constant :PostProof

    class ReplayAccepted
      attr_reader :proof

      def initialize(proof)
        @proof = proof
        freeze
      end

      def inspect = "#<#{self.class} replay claim accepted>"
      alias_method :to_s, :inspect
    end
    private_constant :ReplayAccepted

    class UniqueObject < Hash
      def []=(key, value)
        raise JSON::ParserError, "duplicate member" if key?(key)

        super
      end
    end
    private_constant :UniqueObject

    # clock returns a Time or epoch seconds. transport is for trusted
    # integration/test code; supplying it replaces the built-in HTTPS guard.
    # revoked, if supplied, is a local callable taking (issuer, token_id).
    def initialize(trusted_issuers:, transport: nil, clock: nil, monotonic_clock: nil, revoked: nil, post: nil, fetch_budget: nil)
      unless trusted_issuers.is_a?(Array) && !trusted_issuers.empty? &&
             trusted_issuers.all? { |value| IssuerKeys.valid_issuer?(value) }
        raise ArgumentError, "trusted_issuers must contain HTTPS server identifiers"
      end

      raise ArgumentError, "too many trusted issuers" if trusted_issuers.uniq.size > IssuerKeys::MAX_ISSUERS

      unless post.nil? || post.instance_of?(PostProfile)
        raise ArgumentError, "post must be an AAuth::PostProfile or nil"
      end

      @post = post
      @post_replay_gate = PostReplayGate.new(store: post.replay_store, namespace: post.replay_namespace) if post
      @trusted_issuers = trusted_issuers.map { |value| value.dup.freeze }.uniq.freeze
      @clock = clock || -> { Time.now }
      @revoked = revoked
      @issuer_keys = IssuerKeys.new(transport: transport, monotonic_clock: monotonic_clock, fetch_budget: fetch_budget)
    end

    def verify_request(method:, authority:, target:, headers:, body: nil)
      reject(:unsupported_request) unless
        RequestPolicy.bodyless_get?(method, body) && RequestPolicy.valid_target?(target)

      host = normalize_authority(authority)
      path, delimiter, query = target.partition("?")
      fields = credential_fields(headers)
      return failure(:challenge, "AAuth-Requirement" => "requirement=agent-token") if fields.empty?

      required, allowed = RequestPolicy.get_components(query_present: !delimiter.empty?)
      issuer, subject = verify_signed_request(fields, required, allowed) do
        signature_values(method, host, path, query, fields)
      end
      Result.new(issuer: issuer, agent_id: subject, error: nil, response_headers: EMPTY)
    rescue Rejection => error
      error_result(error)
    rescue IssuerKeys::Unavailable
      failure(:key_unavailable)
    rescue IssuerKeys::InvalidIssuer => error
      error_result(Rejection.new(error.code))
    rescue Fast::SFV::ParseError
      error_result(Rejection.new(:invalid_input))
    rescue OpenSSL::PKey::PKeyError
      error_result(Rejection.new(:invalid_signature))
    end

    # The adapter provides trusted ingress metadata and pre-bounded raw bytes.
    # The returned identity and body are for host authorization, not permission.
    def verify_post_request(method:, authority:, target:, headers:, body:)
      return PostResult.new(error: :post_disabled, response_headers: EMPTY) unless @post

      outcome = verify_post_admission(replay_gate: @post_replay_gate,
                                      method: method, authority: authority, target: target,
                                      headers: headers, body: body, max_body_bytes: @post.max_body_bytes)
      if outcome.is_a?(ReplayAccepted)
        proof = outcome.proof
        PostResult.new(error: nil, response_headers: EMPTY,
                       issuer: proof.issuer, agent_id: proof.agent_id, verified_body: proof.snapshot.body)
      else
        PostResult.new(error: outcome.error, response_headers: outcome.response_headers)
      end
    end

    private

    # RFC 7638 / RFC 8037: use only crv, kty, x from the verified key.
    def self.confirmation_thumbprint(key)
      raw_key = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
      x = Base64.urlsafe_encode64(raw_key, padding: false)
      OpenSSL::Digest::SHA256.digest(JSON.generate("crv" => "Ed25519", "kty" => "OKP", "x" => x)).freeze
    end
    private_class_method :confirmation_thumbprint

    def confirmation_thumbprint(key) = Verifier.send(:confirmation_thumbprint, key)
    def resource_post_proof?(proof) = proof.is_a?(PostProof)

    # Not a public entry point: proof must be followed by a shared replay claim
    # and final freshness check before a public POST result can be constructed.
    def verify_post_proof(method:, authority:, target:, headers:, body:, max_body_bytes: PostAdmission::DEFAULT_MAX_BODY_BYTES, resource: false)
      snapshot = PostAdmission.prepare(method: method, authority: authority, target: target, headers: headers,
                                       body: body, max_body_bytes: max_body_bytes, resource: resource)
      fields = snapshot.headers.slice(*CREDENTIAL_FIELDS)
      if fields.empty?
        return failure(:unsupported_media_type) unless snapshot.headers.key?("content-type")
        return failure(:challenge, "AAuth-Requirement" => "requirement=agent-token")
      end

      path, _, query = snapshot.target.partition("?")
      body_integrity = nil
      check_body = -> { body_integrity = snapshot.check_body_integrity }
      required, allowed = if resource
        RequestPolicy.resource_components(method: "POST", query_present: snapshot.target.include?("?"),
                                          session: true, capabilities: snapshot.headers.key?("aauth-capabilities"))
      else
        [snapshot.required_components, snapshot.allowed_components]
      end
      issuer, subject, key, params, token_expires, token_not_before, token_id =
        verify_signed_request(fields, required, allowed,
                              pre_key_lookup: check_body, include_replay_inputs: true, resource: resource) do
        values = signature_values("POST", snapshot.authority, path, query, fields).merge(body_integrity.component_values)
        resource ? values.merge(resource_signature_values(snapshot.headers)) : values
      end
      PostProof.new(issuer: issuer, agent_id: subject, snapshot: snapshot, body_digest: body_integrity.digest,
                    key: key, params: params, token_expires: token_expires, token_not_before: token_not_before, token_id: token_id)
    rescue Rejection => error
      return failure(:key_unavailable) if resource && error.code == :key_unavailable

      post_error_result(error)
    rescue PostAdmission::Rejection => error
      failure(error.code)
    rescue PostBodyIntegrity::Rejection => error
      error_result(Rejection.new(error.code, error.required_input))
    rescue IssuerKeys::Unavailable
      failure(:key_unavailable)
    rescue IssuerKeys::InvalidIssuer => error
      post_error_result(Rejection.new(error.code))
    rescue Fast::SFV::ParseError
      error_result(Rejection.new(:invalid_input))
    rescue OpenSSL::PKey::PKeyError
      error_result(Rejection.new(:invalid_signature))
    end

    # Internal integration; only a successful replay claim can reach the public result.
    def verify_post_admission(replay_gate:, **request)
      return failure(:replay_unavailable) unless replay_gate.instance_of?(PostReplayGate)

      proof = verify_post_proof(**request)
      return proof unless proof.is_a?(PostProof)

      case replay_gate.claim(proof, window: WINDOW) { check_replay_freshness(proof) }
      when :accepted
        check_replay_freshness(proof)
        ReplayAccepted.new(proof)
      when :duplicate
        failure(:replay_detected, "Signature-Error" => "error=invalid_signature")
      else
        failure(:replay_unavailable)
      end
    rescue Rejection => error
      error_result(error)
    end

    def check_replay_freshness(proof)
      at = now
      check_token_time(proof.token_expires, proof.token_not_before, at)
      check_time(proof.signature_params, at)
    end

    def signature_values(method, authority, path, query, fields)
      {"@method" => method, "@authority" => authority, "@path" => path,
       "@query" => "?#{query}", "signature-key" => fields.fetch("signature-key").strip}
    end

    def verify_signed_request(fields, required, allowed, pre_key_lookup: nil, include_replay_inputs: false, resource: false)
      input, signature, entry = decode_envelope(fields, required, allowed)
      check_time(input.params, now)
      reject(:unsupported_scheme) unless entry.value == "jwt"
      compact = entry.params["jwt"]
      reject(:invalid_jwt) unless sf_string?(compact) && compact.bytesize <= MAX_TOKEN
      reject(:invalid_signature) unless signature.bytesize == 64
      pre_key_lookup&.call
      issuer, subject, jti, expires, not_before, key, kid = agent_token(compact)
      verify_signature_bytes(input, signature, yield, key, kid)

      final_time = now
      check_token_time(expires, not_before, final_time)
      check_time(input.params, final_time)
      if resource
        resource_check_revocation(issuer.freeze, jti.freeze)
      else
        reject(:revoked_jwt) if @revoked&.call(issuer.freeze, jti.freeze)
      end
      identity = [issuer.freeze, subject.freeze]
      include_replay_inputs ? identity + [key, input.params, expires, not_before, jti.freeze] : identity
    end

    def verify_signature_bytes(input, signature, values, key, kid)
      if input.params.key?("keyid")
        keyid = input.params.fetch("keyid")
        reject(:invalid_key) unless sf_string?(keyid) && !keyid.empty? && keyid == kid
      end

      lines = input.items.map { |item| "#{item}: #{values.fetch(item.value)}" }
      base = (lines << "\"@signature-params\": #{input}").join("\n")
      reject(:invalid_signature) unless key.verify(nil, signature, base)
    end

    def normalize_authority(value)
      RequestPolicy.canonical_authority(value) || reject(:unsupported_request)
    end

    def credential_fields(headers)
      reject(:invalid_input) unless headers.is_a?(Hash) && headers.size <= 256

      headers.each_with_object({}) do |(name, value), fields|
        next unless name.is_a?(String) && name.ascii_only? && name.bytesize <= 32

        field = name.downcase
        next unless CREDENTIAL_FIELDS.include?(field)

        reject(:invalid_input) if fields.key?(field) || !value.is_a?(String) ||
                                  value.bytesize > MAX_FIELD || !/\A[\x09\x20-\x7e]*\z/n.match?(value.b)

        fields[field] = value
      end
    end

    def dictionary(value)
      parsed = Fast::SFV.parse_dict(value)
      # RFC 9651 collapses duplicate labels. This profile rejects ambiguity
      # before selection. In a parsed field commas outside strings delimit entries.
      reject(:invalid_input) unless value.gsub(SF_STRING_LITERAL, "").count(",") + 1 == parsed.size
      parsed
    end

    def selected_params_unique?(field, label, expected)
      member = field.gsub(SF_STRING_LITERAL, "").split(",").find do |part|
        part.lstrip.match?(/\A#{Regexp.escape(label)}(?:=|;|\s|\z)/)
      end
      member && member.count(";") == expected
    end

    def decode_envelope(fields, required, allowed)
      reject(:invalid_signature) unless fields.size == CREDENTIAL_FIELDS.size
      key_dict = dictionary(fields.fetch("signature-key"))
      reject(:invalid_signature) unless key_dict.size == 1
      label, entry = key_dict.first
      input = dictionary(fields.fetch("signature-input"))[label]
      signature = dictionary(fields.fetch("signature"))[label]
      reject(:invalid_signature) unless
        input.is_a?(Fast::SFV::InnerList) && signature.is_a?(Fast::SFV::Item) &&
        signature.value.instance_of?(String) && signature.value.encoding == Encoding::BINARY &&
        signature.params.empty?
      reject(:invalid_input) unless entry.is_a?(Fast::SFV::Item) && entry.value.is_a?(Fast::SFV::Token)
      reject(:invalid_input) unless selected_params_unique?(fields.fetch("signature-key"), label, entry.params.size) &&
                                    selected_params_unique?(fields.fetch("signature-input"), label, input.params.size)

      components = input.items.map do |item|
        reject(:invalid_input, required) unless item.params.empty? && sf_string?(item.value) && allowed.include?(item.value)
        item.value
      end
      reject(:invalid_input, required) unless components.uniq == components && (required - components).empty?
      %w[nonce tag].each do |name|
        reject(:invalid_input) if input.params.key?(name) && !sf_string?(input.params[name])
      end
      [input, signature.value, entry]
    end

    def check_time(params, at)
      created = params["created"]
      expires = params["expires"]
      reject(:invalid_signature) unless created.is_a?(Integer) &&
                                    (!params.key?("expires") || (expires.is_a?(Integer) && expires >= created))
      reject(:clock_skew) if created > at + WINDOW
      reject(:invalid_signature) if created < at - WINDOW || (expires && expires <= at)
    end

    def agent_token(compact)
      parts = compact.split(".", -1)
      reject(:invalid_jwt) unless parts.size == 3
      protected, payload, raw = parts
      header = json_object(decode64(protected, :invalid_jwt))
      claims = json_object(decode64(payload, :invalid_jwt))
      signature = decode64(raw, :invalid_jwt)
      reject(:invalid_jwt) unless header["typ"] == "aa-agent+jwt" && identifier?(header["kid"]) &&
                                  !header.key?("crit") && !header.key?("b64") &&
                                  signature.bytesize == 64 && claims["dwk"] == "aauth-agent.json"
      reject(:unsupported_algorithm) unless header["alg"] == "Ed25519"

      issuer, agent, jti, iat, expires = claims.values_at("iss", "sub", "jti", "iat", "exp")
      reject(:invalid_issuer) unless @trusted_issuers.include?(issuer)
      domain = issuer.delete_prefix("https://")
      reject(:invalid_jwt) unless agent_identifier?(agent, domain) && identifier?(jti) &&
                                  iat.is_a?(Integer) && expires.is_a?(Integer) &&
                                  (!claims.key?("ps") || IssuerKeys.valid_issuer?(claims["ps"])) &&
                                  (!claims.key?("parent_agent") || agent_identifier?(claims["parent_agent"], domain))
      # The profile has no resource audience identifier. Never accept a
      # recipient restriction that this verifier cannot check.
      reject(:invalid_jwt) if claims.key?("aud")
      not_before = claims["nbf"]
      if claims.key?("nbf")
        reject(:invalid_jwt) unless (not_before.is_a?(Integer) || not_before.is_a?(Float)) &&
                                    not_before.finite? && not_before < expires
      end
      check_token_time(expires, not_before, now)

      confirmation = claims["cnf"]
      reject(:invalid_key) unless confirmation.is_a?(Hash)
      jwk = confirmation["jwk"]
      request_key = ed25519_key(jwk)
      kid = header.fetch("kid")
      verifying_key = @issuer_keys.resolve(issuer, kid)
      reject(:unknown_key) unless verifying_key
      signing_input = "#{protected}.#{payload}"
      unless ed25519_key(verifying_key).verify(nil, signature, signing_input)
        rotated = @issuer_keys.resolve(issuer, kid, refresh: true)
        reject(:unknown_key) unless rotated
        reject(:invalid_jwt) unless ed25519_key(rotated).verify(nil, signature, signing_input)
      end

      [issuer, agent, jti, expires, not_before, request_key, jwk["kid"]]
    rescue JSON::ParserError, OpenSSL::PKey::PKeyError
      reject(:invalid_jwt)
    end

    def json_object(bytes)
      json = bytes.dup.force_encoding(Encoding::UTF_8)
      reject(:invalid_jwt) unless json.valid_encoding?
      object = JSON.parse(json, object_class: UniqueObject, allow_duplicate_key: false, max_nesting: 16)
      reject(:invalid_jwt) unless object.is_a?(Hash)
      object
    end

    def ed25519_key(jwk)
      reject(:invalid_key) unless jwk.is_a?(Hash)
      reject(:unsupported_algorithm) unless jwk["alg"] == "Ed25519"
      reject(:invalid_key) unless
        jwk.values_at("kty", "crv") == %w[OKP Ed25519] && !jwk.key?("d") &&
        (!jwk.key?("kid") || identifier?(jwk["kid"])) &&
        (!jwk.key?("use") || jwk["use"] == "sig") &&
        (!jwk.key?("key_ops") || jwk["key_ops"] == ["verify"])

      raw = decode64(jwk["x"], :invalid_key)
      reject(:invalid_key) unless raw.bytesize == 32
      spki = OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("1.3.101.112")]),
        OpenSSL::ASN1::BitString.new(raw)
      ])
      OpenSSL::PKey.read(spki.to_der)
    end

    def decode64(value, error)
      reject(error) unless value.is_a?(String) && value.ascii_only? && B64URL.match?(value)
      raw = Base64.urlsafe_decode64(value)
      reject(error) unless Base64.urlsafe_encode64(raw, padding: false) == value
      raw
    rescue ArgumentError
      reject(error)
    end

    def agent_identifier?(value, domain)
      value.is_a?(String) && value.ascii_only? &&
        /\Aaauth:[A-Za-z0-9_.+\-]{1,255}@#{Regexp.escape(domain)}\z/.match?(value)
    end

    def identifier?(value)
      value.is_a?(String) && value.valid_encoding? && !value.empty? && value.bytesize <= 255 &&
        !/[[:cntrl:]]/.match?(value)
    end

    def sf_string?(value) = value.instance_of?(String) && value.encoding != Encoding::BINARY

    def check_token_time(expires, not_before, at)
      reject(:expired_jwt) unless expires > at
      reject(:invalid_jwt) if not_before && not_before > at
    end

    def now = @clock.call.to_f

    def reject(code, required = nil) = raise(Rejection.new(code, required))

    def failure(code, headers = EMPTY)
      Result.new(issuer: nil, agent_id: nil, error: code, response_headers: headers.transform_values(&:freeze).freeze)
    end

    def post_error_result(error)
      # Keep the local diagnostic, but use the published JWT wire error on POST.
      wire_code = error.code == :invalid_issuer ? :invalid_jwt : error.code
      error_result(error, wire_code: wire_code)
    end

    def error_result(error, wire_code: error.code)
      return failure(error.code) if error.code == :unsupported_request

      fields = {"Signature-Error" => "error=#{wire_code}"}
      if error.required
        fields["Signature-Error"] += ", required_input=(#{error.required.map(&:inspect).join(' ')})"
      end
      fields["Accept-Signature-Scheme"] = "jwt" if error.code == :unsupported_scheme
      fields["Accept-Signature-Alg"] = "Ed25519" if error.code == :unsupported_algorithm
      failure(error.code, fields)
    end
  end
end
