# frozen_string_literal: true

require_relative "../verifier"
require_relative "token_verifier"
require_relative "key_fetch_budget"

module AAuth
  module PersonIdentity
    # A directed pseudonym. Both fields are needed to identify a person.
    class Identity
      attr_reader :issuer, :subject

      def initialize(issuer:, subject:)
        @issuer, @subject = issuer.freeze, subject.freeze
        freeze
      end

      def inspect = "#<#{self.class} [redacted]>"
      alias_method :to_s, :inspect
      def pretty_print(printer) = printer.text(inspect)
      def to_json(*) = raise(TypeError, "Person Identity is not serializable")
      def as_json(*) = raise(TypeError, "Person Identity is not serializable")
      def marshal_dump = raise(TypeError, "Person Identity is not serializable")
      def encode_with(*) = raise(TypeError, "Person Identity is not serializable")
    end
    private_constant :Identity

    # Authentication at the configured Resource. Never a grant of permission.
    # The host supplies its TLS/original-target and singleton header guarantees.
    class Resource
      class Result
        attr_reader :identity, :verified_body, :error, :response_headers

        def initialize(identity: nil, verified_body: nil, error: nil, response_headers: {}.freeze)
          @identity, @verified_body, @error, @response_headers = identity, verified_body, error, response_headers
          freeze
        end
        private_class_method :new

        def success? = !identity.nil? && error.nil?
        def inspect = "#<#{self.class} #{success? ? 'authenticated' : error} [redacted]>"
        alias_method :to_s, :inspect
        def pretty_print(printer) = printer.text(inspect)
        def to_json(*) = raise(TypeError, "Person Identity result is not serializable")
        def as_json(*) = raise(TypeError, "Person Identity result is not serializable")
        def marshal_dump = raise(TypeError, "Person Identity result is not serializable")
        def encode_with(*) = raise(TypeError, "Person Identity result is not serializable")
      end

      def initialize(resource_id:, request_origin:, trusted_person_servers:, revocation:, post: nil,
                     transport: nil, clock: nil, monotonic_clock: nil, fetch_budget: nil)
        unless request_origin.instance_of?(String) && request_origin.bytesize <= 268 &&
               request_origin.start_with?("https://") &&
               (authority = request_origin.delete_prefix("https://")) == RequestPolicy.canonical_authority(authority)
          raise ArgumentError, "request_origin must be a canonical configured HTTPS origin"
        end
        unless post.nil? || post.instance_of?(PostProfile)
          raise ArgumentError, "post must be an AAuth::PostProfile or nil"
        end

        verifier = TokenVerifier.new(resource_id:, trusted_person_servers:, revocation:, transport:, clock:,
                                     monotonic_clock:, fetch_budget:)
        @engine = RequestProof.new(verifier:, authority: authority.freeze, post:, clock:)
        freeze
      end

      def verify_request(method:, authority:, target:, headers:, body: nil)
        @engine.authenticate(method:, authority:, target:, headers:, body:)
      end

      # This private adapter shares the fixed HTTP primitive implementation, not
      # the legacy Agent-token entrypoints or policy. It never leaves Resource.
      class RequestProof < Verifier
        HEADER_PROFILE = PostAdmission::FIELD_LIMITS.merge("authorization" => 4128).freeze
        OPERATIONAL = %i[key_unavailable revocation_unavailable clock_unavailable replay_unavailable].freeze
        INTAKE = %i[unsupported_request unsupported_media_type payload_too_large post_disabled].freeze
        ReplayInput = Data.define(:snapshot, :body_digest, :confirmation_thumbprint, :signature_params)
        private_constant :ReplayInput

        def initialize(verifier:, authority:, post:, clock:)
          @token = verifier
          @authority = authority
          @post = post
          @clock = clock || -> { Time.now }
          @replay = PostReplayGate.new(store: post.replay_store, namespace: post.replay_namespace) if post
          freeze
        end

        def authenticate(method:, authority:, target:, headers:, body:)
          reject(:unsupported_request) unless method.instance_of?(String) && %w[GET POST].include?(method) &&
            RequestPolicy.valid_target?(target) && !target.start_with?("//") &&
            RequestPolicy.canonical_authority(authority) == @authority

          method = method.b.freeze
          target = target.b.freeze
          reject(:unsupported_request) unless RequestPolicy.valid_target?(target) && !target.start_with?("//")
          return person_failure(:post_disabled) if method == "POST" && !@post
          reject(:unsupported_request) if method == "GET" && !(body.nil? || (body.instance_of?(String) && body.empty?))

          headers = PostAdmission.send(:snapshot_fields, headers, limits: HEADER_PROFILE)
          reject(:invalid_input) if headers.key?("authorization")
          snapshot = PostAdmission.prepare(method:, authority: @authority, target:, headers:, body:,
                                           max_body_bytes: @post.max_body_bytes) if method == "POST"
          fields = (snapshot ? snapshot.headers : headers).slice(*CREDENTIAL_FIELDS)
          if fields.empty?
            return person_failure(:unsupported_media_type) if snapshot && !snapshot.headers.key?("content-type")
            return person_challenge
          end

          path, delimiter, query = target.partition("?")
          components = if snapshot
                         snapshot.required_components
                       else
                         RequestPolicy.get_components(query_present: !delimiter.empty?).first
                       end
          input, signature, entry = decode_envelope(fields, components, components)
          check_time(input.params, now)
          reject(:unsupported_scheme) unless entry.value == "jwt"
          compact = entry.params["jwt"]
          reject(:invalid_jwt) unless sf_string?(compact) && compact.bytesize <= MAX_TOKEN
          reject(:invalid_signature) unless signature.bytesize == 64

          # A structurally complete Agent preflight is only a challenge, never
          # authentication. It must not perform discovery or run host policy.
          return person_challenge if agent_preflight?(compact)

          integrity = snapshot&.check_body_integrity
          token = @token.verify(compact)
          values = signature_values(method, @authority, path, query, fields)
          values = values.merge(integrity.component_values) if integrity
          verify_signature_bytes(input, signature, values, token.http_key, token.key_id)
          check_time(input.params, now)
          @token.recheck_freshness(token)
          check_time(input.params, now)

          if snapshot
            replay_input = ReplayInput.new(snapshot:, body_digest: integrity.digest,
                                           confirmation_thumbprint: confirmation_thumbprint(token.http_key),
                                           signature_params: input.params)
            outcome = @replay.claim(replay_input, window: WINDOW) { check_time(input.params, now) }
            return person_failure(:replay_unavailable) unless %i[accepted duplicate].include?(outcome)
            return person_failure(:replay_detected, "Signature-Error" => "error=invalid_signature") if outcome == :duplicate

            @token.recheck_freshness(token)
            check_time(input.params, now)
          end

          result(identity: Identity.new(issuer: token.issuer, subject: token.subject), verified_body: snapshot&.body)
        rescue Rejection, PostBodyIntegrity::Rejection => error
          person_error(error.code, error.respond_to?(:required) ? error.required : error.required_input)
        rescue PostAdmission::Rejection => error
          person_error(error.code)
        rescue TokenVerifier::Rejection => error
          person_error(error.code)
        rescue Fast::SFV::ParseError
          person_error(:invalid_input)
        rescue OpenSSL::OpenSSLError
          person_error(:invalid_signature)
        end

        private

        def now
          at = @clock.call
          at = at.to_f if at.instance_of?(Time)
          reject(:clock_unavailable) unless (at.instance_of?(Integer) || at.instance_of?(Float)) &&
            at.finite? && at.between?(0, TokenVerifier::MAX_TIME)

          at
        rescue StandardError
          reject(:clock_unavailable)
        end

        def agent_preflight?(compact)
          protected, payload, signature = compact.split(".", -1)
          reject(:invalid_jwt) unless signature && compact.count(".") == 2
          header = json_object(decode64(protected, :invalid_jwt))
          return false unless header["typ"] == "aa-agent+jwt"

          claims = json_object(decode64(payload, :invalid_jwt))
          reject(:invalid_jwt) unless identifier?(header["kid"]) && header["alg"] == "Ed25519" &&
            !header.key?("crit") && !header.key?("b64") && decode64(signature, :invalid_jwt).bytesize == 64 &&
            claims["dwk"] == "aauth-agent.json" && IssuerKeys.valid_issuer?(claims["iss"]) &&
            agent_identifier?(claims["sub"], claims["iss"].delete_prefix("https://")) &&
            identifier?(claims["jti"]) && claims.values_at("iat", "exp").all? { |item| item.instance_of?(Integer) } &&
            claims["iat"] < claims["exp"] && claims["cnf"].is_a?(Hash)

          ed25519_key(claims["cnf"]["jwk"])
          true
        rescue JSON::ParserError
          reject(:invalid_jwt)
        end

        def result(**values) = Resource::Result.send(:new, **values)
        def person_challenge = person_failure(:challenge, "AAuth-Requirement" => "requirement=person-token")
        def person_failure(error, headers = EMPTY) = result(error:, response_headers: headers.transform_values(&:freeze).freeze)

        def person_error(code, required = nil)
          return person_failure(code) if OPERATIONAL.include?(code) || INTAKE.include?(code)

          wire = error_result(Rejection.new(code, required))
          person_failure(code, wire.response_headers)
        end
      end
      private_constant :RequestProof
    end
  end
end
