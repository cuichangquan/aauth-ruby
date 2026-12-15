# frozen_string_literal: true

require_relative "../signer"
require_relative "../verifier"

module AAuth
  module FederatedAuthorization
    # Bounded PS-to-AS HTTP authentication. Neither class sends a request,
    # grants a scope, trusts inbound metadata, or implements a pending store.
    module ServerWire
      ROLE = "aauth-person.json"
      KID = /\A[\x20-\x7e]{1,255}\z/n
      MAX_EPOCH = 999_999_999_999_999
      private_constant :ROLE, :KID, :MAX_EPOCH

      class Error < StandardError
        attr_reader :code, :required_input

        def initialize(code, required_input: nil)
          @code = code
          @required_input = required_input
          super(code.to_s)
        end
      end

      class Evidence
        attr_reader :issuer, :method, :target, :verified_body, :key_id, :expires_at

        def initialize(issuer:, method:, target:, verified_body:, key_id:, expires_at:)
          @issuer, @method, @target, @verified_body, @key_id, @expires_at =
            issuer, method, target, verified_body, key_id, expires_at
          freeze
        end
        private_class_method :new

        def inspect = "#<#{self.class} [redacted]>"
        alias_method :to_s, :inspect
        def pretty_print(printer) = printer.text(inspect)
        def as_json(*) = raise(TypeError, "server wire evidence is not serializable")
        def to_json(*) = raise(TypeError, "server wire evidence is not serializable")
        def marshal_dump = raise(TypeError, "server wire evidence is not serializable")
        def encode_with(*) = raise(TypeError, "server wire evidence is not serializable")
        def initialize_copy(*) = raise(TypeError, "server wire evidence is not copyable")
      end
      private_constant :Evidence

      # Reuse the exact-wire snapshot implementation without constructing a
      # pretend Agent Token or adding a scheme option to the existing API.
      class Signer < AAuth::Signer
        undef_method :sign_resource_request

        def initialize(issuer:, authority:, private_key:, key_id:, clock: nil)
          issuer = issuer.b.freeze if issuer.instance_of?(String)
          key_id = key_id.b.freeze if key_id.instance_of?(String)
          reject(:invalid_issuer) unless IssuerKeys.valid_issuer?(issuer)
          reject(:invalid_key) unless key_id.instance_of?(String) && KID.match?(key_id)
          @authority = RequestPolicy.canonical_authority(authority)&.freeze
          reject(:invalid_authority) unless @authority
          reject(:invalid_clock) unless clock.nil? || clock.respond_to?(:call)
          @clock = clock || -> { Time.now }
          @key = private_key
          signing_public_key
          @signature_key = %(sig=jwks_uri;id="#{issuer}";dwk="#{ROLE}";kid="#{escape(key_id)}").freeze
          freeze
        end

        private

        def escape(value)
          value.gsub(/["\\]/) { |char| "\\" + char }
        end

        def epoch_seconds
          value = @clock.call
          value = value.to_i if value.instance_of?(Time)
          reject(:invalid_clock) unless value.instance_of?(Integer) && value.between?(0, MAX_EPOCH)
          value
        rescue StandardError
          reject(:invalid_clock)
        end

        # This server key is not a JWT. Enrollment, rotation, and revocation
        # of the signing key are the PS host's responsibility.
        def check_token_time(_now); end

        def reject(code) = raise(ServerWire::Error.new(code), cause: nil)
      end

      class Verifier < AAuth::Verifier
        undef_method :verify_post_request

        ReplayInput = Data.define(:snapshot, :body_digest, :confirmation_thumbprint, :signature_params)
        FIELDS = PostAdmission::FIELD_LIMITS.merge("authorization" => 4128, "aauth-capabilities" => 1024).freeze
        private_constant :ReplayInput, :FIELDS

        def initialize(authority:, trusted_person_servers:, key_resolver:, post:, clock: nil)
          @authority = RequestPolicy.canonical_authority(authority)&.freeze
          unless @authority && trusted_person_servers.instance_of?(Array) &&
                 trusted_person_servers.size.between?(1, IssuerKeys::MAX_ISSUERS) &&
                 trusted_person_servers.all? { |issuer| issuer.instance_of?(String) && IssuerKeys.valid_issuer?(issuer) } &&
                 key_resolver.respond_to?(:call) && post.instance_of?(PostProfile) &&
                 (clock.nil? || clock.respond_to?(:call))
            raise ArgumentError, "authority, bounded trusted PS issuers, key resolver, POST profile and valid clock required"
          end

          @trusted = trusted_person_servers.map { |issuer| issuer.b.freeze }.freeze
          @resolver, @post, @clock = key_resolver, post, clock || -> { Time.now }
          @replay = PostReplayGate.new(store: post.replay_store, namespace: post.replay_namespace)
          freeze
        end

        def verify_request(method:, authority:, target:, headers:, body: nil)
          reject(:unsupported_request) unless method.instance_of?(String) && %w[GET POST].include?(method) &&
            RequestPolicy.canonical_authority(authority) == @authority && RequestPolicy.valid_target?(target)
          method, target = method.b.freeze, target.b.freeze
          reject(:unsupported_request) unless RequestPolicy.valid_target?(target) && !target.start_with?("//")
          fields = PostAdmission.send(:snapshot_fields, headers, limits: FIELDS)
          reject(:invalid_input) if fields.key?("authorization") || fields.key?("aauth-capabilities")

          if method == "POST"
            snapshot = PostAdmission.prepare(method:, authority: @authority, target:, headers: fields, body:,
                                             max_body_bytes: @post.max_body_bytes)
            components = snapshot.required_components
          else
            reject(:unsupported_request) unless body.nil? || (body.instance_of?(String) && body.empty?)
            reject(:invalid_input) if (fields.keys & %w[content-type content-digest content-encoding trailer]).any?
            components = RequestPolicy.get_components(query_present: target.include?("?")).first
          end

          credentials = fields.slice(*CREDENTIAL_FIELDS)
          input, signature, entry = decode_envelope(credentials, components, components)
          check_time(input.params, observed_time)
          reject(:unsupported_scheme) unless entry.value == "jwks_uri"
          reject(:invalid_signature) unless signature.bytesize == 64
          issuer, key_id = entry.params.values_at("id", "kid").map { |part| part.dup.freeze if sf_string?(part) }
          reject(:invalid_key) unless entry.params.keys.sort == %w[dwk id kid] &&
            sf_string?(entry.params["dwk"]) && entry.params["dwk"] == ROLE &&
            IssuerKeys.valid_issuer?(issuer) && key_id && KID.match?(key_id.b)
          reject(:untrusted_person_server) unless @trusted.include?(issuer)

          integrity = snapshot&.check_body_integrity
          key = resolve(issuer, key_id)
          path, _separator, query = target.partition("?")
          values = signature_values(method, @authority, path, query, credentials)
          values = values.merge(integrity.component_values) if integrity
          verify_signature_bytes(input, signature, values, key, key_id)
          expires_at = [input.params.fetch("created") + WINDOW, input.params["expires"]].compact.min
          fresh(input.params, expires_at)
          if snapshot
            replay = ReplayInput.new(snapshot:, body_digest: integrity.digest,
                                     confirmation_thumbprint: confirmation_thumbprint(key), signature_params: input.params)
            outcome = @replay.claim(replay, window: WINDOW) { fresh(input.params, expires_at) }
            reject(:replay_detected) if outcome == :duplicate
            reject(:replay_unavailable) unless outcome == :accepted
            fresh(input.params, expires_at)
          end

          Evidence.send(:new, issuer:, method:, target:, verified_body: snapshot&.body, key_id:, expires_at:)
        rescue Rejection, PostAdmission::Rejection, PostBodyIntegrity::Rejection => error
          required = error.required if error.respond_to?(:required)
          required ||= error.required_input if error.respond_to?(:required_input)
          raise Error.new(error.code, required_input: required), cause: nil
        rescue Fast::SFV::ParseError, OpenSSL::OpenSSLError
          raise Error.new(:invalid_signature), cause: nil
        end

        private

        def resolve(issuer, key_id)
          begin
            jwk = @resolver.call(issuer, key_id)
          rescue StandardError
            reject(:key_unavailable)
          end
          reject(:unknown_key) unless jwk
          reject(:invalid_key) unless jwk.is_a?(Hash) && jwk["kid"] == key_id
          ed25519_key(jwk)
        end

        def fresh(params, expires_at)
          now = observed_time
          check_time(params, now)
          reject(:invalid_signature) unless now < expires_at
        end

        def observed_time
          value = @clock.call
          value = value.to_f if value.instance_of?(Time)
          unless (value.instance_of?(Integer) || value.instance_of?(Float)) && value.between?(0, MAX_EPOCH)
            reject(:clock_unavailable)
          end
          value
        rescue StandardError
          reject(:clock_unavailable)
        end
      end
    end
  end
end
