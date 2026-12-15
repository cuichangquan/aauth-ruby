# frozen_string_literal: true

require "securerandom"
require_relative "token"
require_relative "held"
require_relative "../verifier"
require_relative "../person_identity/discovery"

module AAuth
  module PSAuthorization
    # Opt-in verifier. Never execute application work from the policy callback.
    # Only dispatch when the returned result is authorized and use its exact
    # verified body. Authenticated Person identity alone never authorizes a route.
    class Resource
      # A trusted status adapter must return a short-lived observation at the
      # source. Cache retrieval time must not replace observed_at.
      Observation = Data.define(:status, :observed_at, :valid_until)
      PendingReceipt = Held::Receipt
      Evidence = Data.define(:credential_kind, :issuer, :subject, :scopes, :method, :target, :verified_body, :expires_at) do
        include Token::Redacted
      end

      class Decision
        attr_reader :kind, :required_scopes

        def self.allow(required_scopes:) = new(:allow, required_scopes)
        def self.challenge(required_scopes:) = new(:challenge, required_scopes)
        def self.hold(required_scopes:) = new(:hold, required_scopes)
        def self.deny = new(:deny, [])

        def initialize(kind, scopes)
          unless scopes.instance_of?(Array) && scopes.size <= 32 &&
                 scopes.all? { |scope| scope.instance_of?(String) && scope.bytesize <= 96 }
            raise ArgumentError, "invalid required scopes"
          end

          @kind, @required_scopes = kind, scopes.map { |scope| scope.dup.freeze }.freeze
          freeze
        end
        private_class_method :new
      end

      class Result
        include Token::Redacted
        attr_reader :status, :error, :response_headers, :evidence, :body

        def initialize(status:, error: nil, evidence: nil, response_headers: {}, body: nil)
          @status, @error, @evidence, @body = status, error, evidence, body
          @response_headers = response_headers.transform_values(&:freeze).freeze
          freeze
        end
        private_class_method :new

        def authorized? = !evidence.nil?
      end

      def initialize(resource_id:, request_origin:, person_server:, scope_descriptions:,
                     signing_key:, key_id:, revocation:, post: nil, transport: nil,
                     clock: nil, monotonic_clock: nil, fetch_budget: nil, observation_max_age: 30,
                     pending_store: nil, pending_path_prefix: "/pending/")
        unless IssuerKeys.valid_issuer?(resource_id) && IssuerKeys.valid_issuer?(person_server) &&
               request_origin.instance_of?(String) && request_origin.start_with?("https://") &&
               (authority = request_origin.delete_prefix("https://")) == RequestPolicy.canonical_authority(authority)
          raise ArgumentError, "configure canonical HTTPS Resource and Person Server identities and request origin"
        end
        unless signing_key.instance_of?(OpenSSL::PKey::PKey) && signing_key.oid == "ED25519" &&
               key_id.instance_of?(String) && key_id.ascii_only? && key_id.bytesize.between?(1, 255) &&
               /\A[!-~]+\z/.match?(key_id)
          raise ArgumentError, "configure an Ed25519 Resource signing key and key id"
        end
        unless revocation.respond_to?(:call) && (post.nil? || post.instance_of?(PostProfile)) &&
               observation_max_age.instance_of?(Integer) && observation_max_age.between?(1, 300) &&
               (clock.nil? || clock.respond_to?(:call))
          raise ArgumentError, "configure a trusted revocation callback and valid clock/POST options"
        end

        access_server = federation_access_server
        if access_server && !federation_resource_hold? && (pending_store || pending_path_prefix != "/pending/")
          raise ArgumentError, "Resource-held invocation is not supported for federation"
        end

        @scope_descriptions = registry(scope_descriptions)
        if access_server
          fetch_budget ||= PersonIdentity::Discovery::FetchBudget.new(
            monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
          )
          access_resolver = federation_access_resolver(access_server, transport:, monotonic_clock:, fetch_budget:)
        end
        discovery = PersonIdentity::Discovery.new(trusted_person_servers: [person_server], transport:,
                                                    monotonic_clock:, fetch_budget:)
        @engine = Admission.new(resource_id: resource_id.dup.freeze, person_server: person_server.dup.freeze,
                                authority: authority.freeze, scope_names: @scope_descriptions.keys.freeze,
                                signing_key:, key_id: key_id.dup.freeze, revocation:, post:, clock:,
                                observation_max_age:, resolver: discovery.method(:resolve), pending_store:,
                                pending_path_prefix:, access_server:, access_resolver:)
        freeze
      end
      attr_reader :scope_descriptions

      def admit_request(method:, authority:, target:, headers:, body: nil, policy:)
        raise ArgumentError, "provide a side-effect-free authorization policy" unless policy.respond_to?(:call)

        @engine.call(method:, authority:, target:, headers:, body:, policy:)
      end

      # Use only on the configured dedicated pending GET route. `policy`
      # applies to the original held invocation on every poll, including a
      # cached result read. `invoke` runs only after the store atomically claims
      # the original request. Host is responsible for any durable effects.
      def poll_pending(authority:, target:, headers:, policy:, invoke:)
        unless policy.respond_to?(:call) && invoke.respond_to?(:call)
          raise ArgumentError, "provide a read policy and a controlled invocation handler"
        end
        @engine.call(method: "GET", authority:, target:, headers:, body: nil, policy:, poll_host: invoke)
      end

      private

      # Only the explicit four-party entry point overrides this private hook.
      def federation_access_server = nil
      def federation_resource_hold? = false

      def registry(value)
        reserved_identity = %w[openid profile email address phone offline_access groups roles tenant]
        unless value.instance_of?(Hash) && value.size.between?(1, 32) &&
               value.all? { |name, desc| name.instance_of?(String) && !reserved_identity.include?(name) &&
                 desc.instance_of?(String) && desc.valid_encoding? && desc.bytesize.between?(1, 1024) }
          raise ArgumentError, "configure supported Resource scope descriptions"
        end
        names = Token.scope_list(value.keys.join(" "))
        raise ArgumentError, "configure exact Resource scope names" unless names == value.keys

        value.to_h { |name, description| [name.dup.freeze, description.dup.freeze] }.freeze
      rescue Token::Rejected
        raise ArgumentError, "configure exact Resource scope names", cause: nil
      end

      class Admission < Verifier
        MAX_TIME = (2**53) - 1
        FIELD_LIMITS = PostAdmission::FIELD_LIMITS.merge("authorization" => 4128).freeze
        OPERATIONAL = %i[clock_unavailable key_unavailable revocation_unavailable replay_unavailable policy_unavailable
                         signing_unavailable pending_unavailable].freeze
        ReplayInput = Data.define(:snapshot, :body_digest, :confirmation_thumbprint, :signature_params)
        private_constant :ReplayInput

        def initialize(resource_id:, person_server:, authority:, scope_names:, signing_key:, key_id:,
                       revocation:, post:, clock:, observation_max_age:, resolver:, pending_store:, pending_path_prefix:,
                       access_server:, access_resolver:)
          @resource_id, @person_server, @authority, @scope_names = resource_id, person_server, authority, scope_names
          @signing_key, @key_id, @revocation = signing_key, key_id, revocation
          @post, @clock = post, clock || -> { Time.now }
          @observation_max_age, @resolver = observation_max_age, resolver
          @access_server, @access_resolver = access_server, access_resolver
          @replay = PostReplayGate.new(store: post.replay_store, namespace: post.replay_namespace) if post
          if pending_store
            @held = Held.new(store: pending_store, prefix: pending_path_prefix, clock: method(:now),
                             access_server:, resource_id:, authority:)
          end
          freeze
        end

        def call(method:, authority:, target:, headers:, body:, policy:, poll_host: nil)
          return fail_result(:pending_unavailable) if poll_host && !@held
          reject(:unsupported_request) unless method.instance_of?(String) && %w[GET POST].include?(method) &&
            RequestPolicy.valid_target?(target) && RequestPolicy.canonical_authority(authority) == @authority
          method, target = method.b.freeze, target.b.freeze
          reject(:unsupported_request) unless RequestPolicy.valid_target?(target) && !target.start_with?("//")
          return fail_result(:post_disabled) if method == "POST" && !@post
          reject(:unsupported_request) if method == "GET" &&
            !(body.nil? || (body.instance_of?(String) && body.empty?))

          headers = PostAdmission.send(:snapshot_fields, headers, limits: FIELD_LIMITS)
          reject(:invalid_input) if headers.key?("authorization")
          snapshot = PostAdmission.prepare(method:, authority: @authority, target:, headers:, body:,
                                           max_body_bytes: @post.max_body_bytes) if method == "POST"
          fields = (snapshot ? snapshot.headers : headers).slice(*CREDENTIAL_FIELDS)
          return person_required if fields.empty?

          path, separator, query = target.partition("?")
          components = snapshot ? snapshot.required_components :
            RequestPolicy.get_components(query_present: !separator.empty?).first
          input, signature, entry = decode_envelope(fields, components, components)
          check_time(input.params, now)
          reject(:unsupported_scheme) unless entry.value == "jwt"
          compact = entry.params["jwt"]
          reject(:invalid_jwt) unless sf_string?(compact) && compact.bytesize <= MAX_TOKEN
          reject(:invalid_signature) unless signature.bytesize == 64

          kind = Token.request_kind(compact)
          return person_required if kind == :agent

          integrity = snapshot&.check_body_integrity
          proof = verify_credential(compact, kind)
          values = signature_values(method, @authority, path, query, fields)
          values = values.merge(integrity.component_values) if integrity
          verify_signature_bytes(input, signature, values, proof.key, proof.key_id)
          check_current(proof, input.params)
          return handle_poll(proof, input.params, target, policy, poll_host) if poll_host

          if snapshot
            replay = ReplayInput.new(snapshot:, body_digest: integrity.digest, confirmation_thumbprint: confirmation_thumbprint(proof.key),
                                     signature_params: input.params)
            outcome = @replay.claim(replay, window: WINDOW) { check_time(input.params, now); Token.recheck(proof, clock: @clock) }
            return fail_result(:replay_unavailable) unless %i[accepted duplicate].include?(outcome)
            return fail_result(:replay_detected) if outcome == :duplicate

            check_current(proof, input.params)
          end

          evidence = Evidence.new(credential_kind: proof.kind, issuer: proof.ps, subject: proof.subject, scopes: proof.scopes,
                                  method:, target:, verified_body: snapshot&.body, expires_at: proof.expires_at)
          decision = host_decision(policy, evidence)
          return fail_result(:forbidden) if decision.kind == :deny

          scopes = validated_scopes(decision.required_scopes)
          if decision.kind == :allow
            return fail_result(:forbidden) unless proof.kind == :auth && (scopes - proof.scopes).empty?

            check_current(proof, input.params)
            return result(status: 200, evidence:)
          end

          return fail_result(:pending_unavailable) if decision.kind == :hold && @access_server && !@held

          check_current(proof, input.params)
          challenge = issue(proof, scopes, now.to_i)
          # Signing can cross an expiry/observation boundary. No challenge
          # leaves until the original request remains current.
          check_current(proof, input.params)
          reject(:signing_unavailable) unless now < challenge.last
          response_headers = {"AAuth-Requirement" => "requirement=auth-token; resource-token=\"#{challenge.first}\"",
                              "Cache-Control" => "no-store"}
          if decision.kind == :hold
            return fail_result(:pending_unavailable) unless @held
            location = @held.create(proof:, evidence:, scopes:, expires_at: challenge.last)
            return fail_result(:pending_unavailable) unless location

            check_current(proof, input.params)
            reject(:signing_unavailable) unless now < challenge.last
            response_headers.merge!("Location" => location, "Retry-After" => "5")
            response_headers["Content-Type"] = "application/json" if @access_server
            return result(status: 202, error: :auth_token_required,
                          response_headers: response_headers,
                          body: '{"status":"pending"}'.freeze)
          end
          result(status: 401, error: :auth_token_required, response_headers:)
        rescue Rejection, PostBodyIntegrity::Rejection, PostAdmission::Rejection, Token::Rejected => error
          fail_result(error.code, error.respond_to?(:required) ? error.required : nil)
        rescue Fast::SFV::ParseError, OpenSSL::OpenSSLError
          fail_result(:invalid_signature)
        end

        private

        def verify_credential(compact, kind)
          if kind == :auth && @access_server
            proof = Token.verify(compact, kind: :federated_auth, issuer: @access_server, audience: @resource_id,
                                 person_server: @person_server, resolver: @access_resolver, clock: @clock)
            reject(:invalid_scope) unless (proof.scopes - @scope_names).empty?
            proof
          else
            Token.verify(compact, kind:, issuer: @person_server, audience: @resource_id,
                         resolver: @resolver, clock: @clock)
          end
        end

        def handle_poll(proof, signature_params, target, policy, host)
          return fail_result(:forbidden) unless proof.kind == :auth
          evidence = nil
          outcome = @held.poll(proof:, target:, host: ->(_invocation) { host.call(evidence) }) do |_, invocation|
            check_current(proof, signature_params)
            evidence = Evidence.new(credential_kind: :auth, issuer: proof.ps, subject: proof.subject,
                                    scopes: proof.scopes, method: invocation.method, target: invocation.target,
                                    verified_body: invocation.body, expires_at: proof.expires_at)
            decision = host_decision(policy, evidence)
            reject(:forbidden) unless decision.kind == :allow &&
              (validated_scopes(decision.required_scopes) - proof.scopes).empty?
            check_current(proof, signature_params)
          end
          case outcome
          when Held::Receipt
            result(status: outcome.status, body: outcome.body, response_headers: outcome.headers)
          when :pending
            headers = {"Location" => target, "Retry-After" => "5", "Cache-Control" => "no-store"}
            headers["Content-Type"] = "application/json" if @access_server
            result(status: 202, response_headers: headers,
                   body: '{"status":"pending"}'.freeze)
          when :gone then result(status: 410, error: :pending_gone, response_headers: {"Cache-Control" => "no-store"})
          when :denied then fail_result(:forbidden)
          when :outcome_unknown
            result(status: 409, error: :outcome_unknown,
                   response_headers: {"Content-Type" => "application/problem+json", "Cache-Control" => "no-store"},
                   body: '{"type":"about:blank","title":"Held invocation outcome unknown","status":409}'.freeze)
          else fail_result(:pending_unavailable)
          end
        rescue Rejection, Token::Rejected
          raise
        rescue StandardError
          fail_result(:pending_unavailable)
        end

        def check_current(proof, signature_params)
          check_time(signature_params, now)
          Token.recheck(proof, clock: @clock)
          observation = status_observation(proof)
          at = now
          unless observation.instance_of?(Observation) && epoch?(observation.observed_at) &&
                 epoch?(observation.valid_until) && observation.observed_at <= at && observation.valid_until > at &&
                 (at - observation.observed_at) <= @observation_max_age
            reject(:revocation_unavailable)
          end
          reject(:revoked_jwt) if observation.status == :revoked
          reject(:revocation_unavailable) unless observation.status == :active
          Token.recheck(proof, clock: @clock)
          check_time(signature_params, now)
        end

        def status_observation(proof)
          @revocation.call(kind: proof.kind, issuer: proof.issuer, jti: proof.jti)
        rescue StandardError
          reject(:revocation_unavailable)
        end

        def host_decision(policy, evidence)
          decision = policy.call(evidence)
          reject(:policy_unavailable) unless decision.instance_of?(Decision) &&
            %i[deny allow challenge hold].include?(decision.kind)
          decision
        rescue StandardError
          reject(:policy_unavailable)
        end

        def validated_scopes(scopes)
          parsed = Token.scope_list(scopes.join(" "))
          reject(:policy_unavailable) unless parsed == scopes && (parsed - @scope_names).empty?
          parsed
        rescue Token::Rejected
          reject(:policy_unavailable)
        end

        def issue(proof, scopes, at)
          expires = [at + 300, proof.expires_at].min
          reject(:expired_jwt) unless expires > at
          protected = b64(JSON.generate("typ" => "aa-resource+jwt", "alg" => "Ed25519", "kid" => @key_id))
          claims = b64(JSON.generate("iss" => @resource_id, "dwk" => "aauth-resource.json", "aud" => @access_server || proof.ps,
                                     "ps" => proof.ps, "sub" => proof.subject, "presented_jti" => proof.jti,
                                     "agent_jkt" => proof.thumbprint, "scope" => scopes.join(" "), "iat" => at,
                                     "exp" => expires, "jti" => SecureRandom.hex(24)))
          base = "#{protected}.#{claims}"
          ["#{base}.#{b64(@signing_key.sign(nil, base))}", expires]
        rescue OpenSSL::OpenSSLError
          reject(:signing_unavailable)
        end

        def b64(value) = Base64.urlsafe_encode64(value, padding: false)
        def epoch?(value) = value.instance_of?(Integer) && value.between?(0, MAX_TIME)

        def now
          at = @clock.call
          at = at.to_f if at.instance_of?(Time)
          reject(:clock_unavailable) unless (at.instance_of?(Integer) || at.instance_of?(Float)) &&
            at.finite? && at.between?(0, MAX_TIME)
          at
        rescue StandardError
          reject(:clock_unavailable)
        end

        def person_required
          result(status: 401, error: :person_token_required,
                 response_headers: {"AAuth-Requirement" => "requirement=person-token", "Cache-Control" => "no-store"})
        end

        def fail_result(code, required = nil)
          return result(status: 503, error: code) if OPERATIONAL.include?(code)
          return result(status: 403, error: code) if code == :forbidden
          return result(status: 413, error: code) if code == :payload_too_large
          return result(status: 415, error: code) if code == :unsupported_media_type
          return result(status: 400, error: code) if %i[unsupported_request post_disabled].include?(code)

          wire_code = {replay_detected: :invalid_signature, invalid_scope: :invalid_jwt}.fetch(code, code)
          wire = error_result(Rejection.new(code, required), wire_code:)
          result(status: 401, error: code, response_headers: wire.response_headers)
        end

        def result(**values) = Result.send(:new, **values)
      end
      private_constant :Admission
    end
  end
end
