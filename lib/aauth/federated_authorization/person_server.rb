# frozen_string_literal: true

require_relative "../person_identity/agent"
require_relative "../ps_authorization/resource"
require_relative "proofs"
require_relative "access_server"
require_relative "response"
require_relative "server_wire"

module AAuth
  module FederatedAuthorization
    # PS relay primitives. The Host owns user identity, consent, claims
    # disclosure, and any Agent-facing pending record. No request is sent
    # by this class; send only to the configured origin over verified TLS.
    class PersonServer
      HTTPResponse = PersonIdentity::Agent::Response

      class RelayAgentVerifier < Verifier
        def initialize(proofs:, person_server:, **options)
          super(**options)
          @proofs, @person_server = proofs, person_server
        end

        # Per-request copy captures only the proof actually used by the
        # exact-wire verifier, with no second AP lookup (even for no-store).
        def verify_relay(**input)
          verifier = dup
          result = verifier.verify_post_request(**input)
          [result, verifier.verified_agent]
        end

        attr_reader :verified_agent

        private

        def agent_token(wire)
          @verified_agent = @proofs.verify_agent(wire, person_server: @person_server)
          p = @verified_agent
          [p.issuer, p.subject, p.jti, p.expires_at, p.not_before, p.key, p.key_id]
        rescue Error => error
          reject(error.code)
        end
      end
      private_constant :RelayAgentVerifier
      Grant = Data.define(:auth_token, :expires_in) do
        include PSAuthorization.const_get(:Token, false)::Redacted
        def body = JSON.generate("auth_token" => auth_token, "expires_in" => expires_in).freeze
      end
      Step = Data.define(:state, :grant, :requirement) do
        include PSAuthorization.const_get(:Token, false)::Redacted
      end

      def initialize(issuer:, access_server:, auth_token_target:, trusted_resources:, trusted_agent_providers:,
                     signing_key:, key_id:, post:, revocation:, clock: nil, monotonic_clock: nil, transport: nil,
                     fetch_budget: nil, observation_max_age: 30, disclosed_claims: [])
        unless IssuerKeys.valid_issuer?(issuer) && IssuerKeys.valid_issuer?(access_server) &&
               RequestPolicy.valid_target?(auth_token_target) && !auth_token_target.start_with?("//") &&
               !auth_token_target.include?("?") && post.instance_of?(PostProfile) &&
               disclosed_claims.instance_of?(Array) && disclosed_claims.size <= 32 &&
               disclosed_claims.all? { _1.instance_of?(String) && /\A[A-Za-z0-9_][A-Za-z0-9_.:\/-]{0,127}\z/.match?(_1) &&
                 !%w[sub iss aud cnf jti iat exp nbf ps scope dwk].include?(_1) }
          raise ArgumentError, "configure the PS relay route and POST policy"
        end
        @issuer, @target, @origin = [issuer, auth_token_target, access_server].map { _1.b.freeze }
        @authority = @issuer.delete_prefix("https://").freeze
        @disclosed_claims = disclosed_claims.map { _1.b.freeze }.uniq.freeze
        @monotonic_clock = monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        budget = fetch_budget || PersonIdentity::Discovery::FetchBudget.new(@monotonic_clock)
        @proofs = Proofs.new(access_server: @origin, person_servers: [@issuer], resources: trusted_resources,
                            agent_providers: trusted_agent_providers, revocation:, clock:, monotonic_clock:,
                            transport:, fetch_budget: budget, observation_max_age:)
        @agent_wire = RelayAgentVerifier.new(proofs: @proofs, person_server: @issuer, trusted_issuers: trusted_agent_providers, transport:, clock:, monotonic_clock:,
                                  post:, fetch_budget: budget)
        @signer = ServerWire::Signer.new(issuer: @issuer, authority: @origin.delete_prefix("https://"),
                                         private_key: signing_key, key_id:, clock:)
        freeze
      end

      # authorize receives only authenticated evidence and must return true to
      # forward; consent and all associated account mapping belong to the Host.
      def begin_exchange(authority:, target:, headers:, body:, authorize:)
        fail_with(:unexpected_target) unless target.instance_of?(String) && target.b.freeze == @target &&
          RequestPolicy.canonical_authority(authority) == @authority
        fail_with(:policy_unavailable) unless authorize.respond_to?(:call)
        fields = PostAdmission.send(:snapshot_fields, headers, limits: PostAdmission::RESOURCE_FIELDS)
        fail_with(:invalid_request) if fields.key?("authorization") || fields.key?("aauth-capabilities")
        verified, agent_proof = @agent_wire.verify_relay(method: "POST", authority: @authority, target: @target, headers: fields, body:)
        fail_with(verified.error) unless verified.success?
        agent_token = extract_agent(fields["signature-key"])
        data = Proofs.object(verified.verified_body, keys: %w[resource_token presented_token capabilities])
        caps = data.fetch("capabilities", [])
        fail_with(:unsupported_capability) unless caps.instance_of?(Array) && caps.size <= 2 &&
          caps.uniq == caps && (caps - %w[interaction clarification]).empty?
        wires = data.slice("resource_token", "presented_token").merge("agent_token" => agent_token)
        bundle = @proofs.validate(wires, person_server: @issuer, verified_agent: agent_proof)
        @proofs.current(bundle)
        evidence = AccessServer::Evidence.new(person_server: @issuer, subject: bundle.resource.subject,
                                               resource: bundle.resource.issuer, agent_issuer: bundle.agent.issuer,
                                               agent_id: bundle.agent.subject, requested_scopes: bundle.resource.scopes,
                                               expires_at: [bundle.resource.expires_at, bundle.agent.expires_at,
                                                            bundle.presented.expires_at].min)
        fail_with(:denied) unless authorize_host(authorize, evidence)
        path = @proofs.endpoint
        @proofs.current(bundle)
        request = @signer.sign_request(method: "POST", target: path, body: JSON.generate(wires))
        Exchange.send(:new, origin: @origin, bundle:, proofs: @proofs, signer: @signer,
                       request:, monotonic: @monotonic_clock, allowed_claims: @disclosed_claims)
      rescue PostAdmission::Rejection, ServerWire::Error => error
        fail_with(error.code)
      rescue PersonIdentity::Discovery::Unavailable, PersonIdentity::Discovery::InvalidIssuer
        fail_with(:as_unreachable)
      end

      private

      def extract_agent(value)
        fail_with(:invalid_agent_token) unless value
        dictionary = Fast::SFV.parse_dict(value)
        entry = dictionary.values.first
        fail_with(:invalid_agent_token) unless dictionary.size == 1 && entry.instance_of?(Fast::SFV::Item) &&
          entry.value.instance_of?(Fast::SFV::Token) && entry.value == "jwt" && entry.params.keys == ["jwt"]
        token = entry.params["jwt"]
        fail_with(:invalid_agent_token) unless token.instance_of?(String) && token.bytesize.between?(1, 8192)
        token
      rescue Fast::SFV::ParseError, NoMethodError
        fail_with(:invalid_agent_token)
      end

      def authorize_host(policy, evidence)
        policy.call(evidence).equal?(true)
      rescue StandardError
        fail_with(:policy_unavailable)
      end

      def fail_with(code) = raise(Error.new(code), cause: nil)

      class Exchange
        include PSAuthorization.const_get(:Token, false)::Redacted

        def initialize(origin:, bundle:, proofs:, signer:, request:, monotonic:, allowed_claims:)
          @origin, @bundle, @proofs, @signer, @request, @monotonic, @allowed_claims =
            origin, bundle, proofs, signer, request, monotonic, allowed_claims
          @deadline = tick + 300
          @lock = Mutex.new
        end
        private_class_method :new

        def request = @lock.synchronize { @request }

        def receive(response:)
          @lock.synchronize do
            fail_with(:unmatched_response) unless @request && response.instance_of?(HTTPResponse) &&
              response.request.equal?(@request) && response.origin == @origin

            sent, @request = @request, nil
            previous, @pending = @pending, nil
            current
            requirement = Response.parse(origin: @origin, request_target: sent.target, status: response.status,
                                         headers: response.headers, body: response.body,
                                         prior_interval: previous&.retry_after)
            if requirement.state == :grant
              proof = @proofs.grant(requirement.auth_token, @bundle)
              seconds = proof.expires_at - @proofs.time.ceil
              fail_with(:expired_jwt) unless seconds.positive?
              return Step.new(state: :authorized, grant: Grant.new(auth_token: requirement.auth_token, expires_in: seconds),
                              requirement: nil)
            end
            if requirement.pending?
              fail_with(:invalid_pending) if previous && requirement.poll_target != previous.poll_target
              # A 429 following a write cannot implicitly resubmit the write.
              # Expose a safe pending GET deadline only.
              started = tick
              interval = requirement.retry_after
              @eligible = started + interval
              @answer_by = started + (requirement.timeout || 300)
              fail_with(:expired_acquisition) if @eligible >= @deadline
              @pending = requirement
            end
            Step.new(state: requirement.state, grant: nil, requirement:)
          end
        rescue Response::Error
          fail_with(:as_unreachable)
        end

        # For a 402 the Host may poll only after confirmation from the
        # external settlement mechanism; this never initiates payment.
        def poll_request(payment_confirmed: false)
          @lock.synchronize do
            fail_with(:not_pending) unless @pending && !@request
            fail_with(:continuation_required) if %i[claims clarification].include?(@pending.state)
            fail_with(:payment_required) if @pending.state == :payment_required && !payment_confirmed.equal?(true)
            follow(method: "GET")
          end
        end

        # Deliberately narrow flat JSON claims profile (Sidecat peer convention).
        # A Host has to choose the values explicitly. Never infer or release sub.
        def claims_request(claims:)
          @lock.synchronize do
            fail_with(:not_pending) unless @pending&.state == :claims && !@request
            required = @pending.required_claims
            fail_with(:claims_not_allowed) unless claims.instance_of?(Hash) &&
              claims.keys.sort_by(&:to_s) == required.sort && (required - @allowed_claims).empty? &&
              claims.all? { |_, value| value.instance_of?(String) && value.valid_encoding? && value.bytesize.between?(1, 2048) }
            follow(method: "POST", body: JSON.generate(claims))
          end
        end

        def clarify_request(answer:)
          @lock.synchronize do
            fail_with(:not_pending) unless @pending&.state == :clarification && !@request
            fail_with(:expired_acquisition) if tick >= @answer_by
            fail_with(:invalid_clarification) unless answer.instance_of?(String) && answer.valid_encoding? &&
              answer.bytesize.between?(1, 4096) && (!@pending.options || @pending.options.include?(answer))
            follow(method: "POST", body: JSON.generate("action" => "clarification_response", "clarification_response" => answer))
          end
        end

        # Do not expose a replay method for either POST. The Host reports
        # unknown outcomes and must decide whether to start a new exchange.
        def abandon
          @lock.synchronize { @request = @pending = nil }
          nil
        end

        private

        def follow(method:, body: nil)
          current
          fail_with(:poll_too_early) if tick < @eligible
          @request = @signer.sign_request(method:, target: @pending.poll_target, body:)
        rescue ServerWire::Error => error
          fail_with(error.code)
        end

        def current
          fail_with(:expired_acquisition) if tick >= @deadline
          @proofs.current(@bundle)
        end

        def tick
          value = @monotonic.call
          fail_with(:clock_unavailable) unless (value.instance_of?(Integer) || value.instance_of?(Float)) && value.finite?
          value
        rescue StandardError
          fail_with(:clock_unavailable)
        end
        def fail_with(code) = raise(Error.new(code), cause: nil)
      end
      private_constant :Exchange
    end
  end
end
