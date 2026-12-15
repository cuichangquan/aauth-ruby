# frozen_string_literal: true

require_relative "token"
require_relative "../person_identity/agent"

module AAuth
  module PSAuthorization
    # Transport-neutral planner. The caller sends only the returned immutable
    # requests over authenticated HTTPS to their configured origins, does not
    # follow redirects, and reports results against the actual sent request.
    # This class does not send requests or retry business operations.
    class Agent
      module Handle
        include Token::Redacted

        private

        def initialize_copy(*) = raise(TypeError, "authorization handle is not copyable")
      end
      private_constant :Handle
      include Handle
      Response = PersonIdentity::Agent::Response

      class Error < StandardError
        attr_reader :code

        def initialize(code)
          @code = code
          super(code.to_s)
        end
      end

      class Credential
        include Handle
        attr_reader :scopes, :expires_at

        def initialize(agent:, compact:, proof:, signer:)
          @agent, @compact, @proof, @signer = agent, compact, proof, signer
          @scopes, @expires_at = proof.scopes, proof.expires_at
          freeze
        end
        private_class_method :new

        private

        attr_reader :agent, :compact, :proof, :signer
      end

      class Attempt
        include Handle
        attr_reader :request

        def initialize(agent:, credential:, request:)
          @agent, @credential, @request = agent, credential, request
          @used, @lock = false, Mutex.new
        end
        private_class_method :new

        private

        attr_reader :agent, :credential

        def claim
          @lock.synchronize do
            return false if @used

            @used = true
          end
        end
      end

      Step = Data.define(:state, :error, :retry_after, :interaction_url, :interaction_code,
                         :credential, :delivery, :response, :attempt) do
        include Token::Redacted

        def pending? = %i[pending approval interaction interacting backoff].include?(state)
      end

      class StrictObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate member" if key?(key)

          super
        end
      end

      # Shares the existing HTTPS/cache/JWKS controls, but with distinct keys
      # and metadata for the Resource and Person Server roles.
      class Discovery < PersonIdentity::Discovery
        def initialize(resource_metadata: false, **options)
          super(**options)
          @resource_metadata = resource_metadata
          @endpoint_lock = Mutex.new
          @endpoints = {}
        end

        def auth_endpoint(issuer)
          raise InvalidIssuer unless @entries.key?(issuer) && !@resource_metadata

          @endpoint_lock.synchronize do
            cached = @endpoints[issuer]
            return cached[0] if cached && @clock.call < cached[1]

            @endpoints.delete(issuer)
            metadata, expires, cacheable = fetch_json(issuer + PersonIdentity::Discovery::PATH)
            raise IssuerMismatch unless metadata["issuer"] == issuer

            same_origin_endpoint!(metadata["jwks_uri"], issuer, allow_query: true)
            %w[person_token_endpoint auth_token_endpoint].each do |field|
              same_origin_endpoint!(metadata[field], issuer, allow_query: false)
            end
            target = IssuerKeys.https_uri(metadata.fetch("auth_token_endpoint")).request_uri.freeze
            if cacheable
              raise Unavailable unless @clock.call < expires

              @endpoints[issuer] = [target, expires].freeze
            end
            target
          end
        end

        private

        def discover(issuer)
          return super unless @resource_metadata

          metadata, metadata_until, metadata_cacheable = fetch_json(issuer + "/.well-known/aauth-resource.json")
          raise IssuerMismatch unless metadata["issuer"] == issuer

          url = metadata["jwks_uri"]
          same_origin_endpoint!(url, issuer, allow_query: true)
          yield
          set, keys_until, keys_cacheable = fetch_json(url)
          at = @clock.call
          if (metadata_cacheable && metadata_until <= at) || (keys_cacheable && keys_until <= at)
            raise Unavailable
          end
          keys = set["keys"]
          raise Unavailable unless keys.instance_of?(Array) && keys.size <= MAX_KEYS

          [freeze_tree(keys), [metadata_until, keys_until].min]
        end
      end

      class BoundSigner < Signer
        def initialize(authority:, private_key:, compact:, proof:, clock:)
          @proof = proof
          super(authority:, private_key:, agent_token: compact, clock:)
        end

        private

        def check_token(compact, public_key)
          bound = OpenSSL::ASN1.decode(@proof.key.public_to_der).value.fetch(1).value
          reject(:key_mismatch) unless OpenSSL.fixed_length_secure_compare(public_key, bound)

          result = [compact, @proof.expires_at, @proof.not_before]
          @proof = nil
          result
        end
      end

      MAX_PENDING = 1200
      MAX_TOKEN = 8192
      MAX_FIELD = 16_384
      CHALLENGE = /\Arequirement[ \t]*=[ \t]*auth-token[ \t]*;[ \t]*resource-token[ \t]*=[ \t]*"([A-Za-z0-9._-]{1,8192})"\z/
      private_constant :MAX_PENDING, :MAX_TOKEN, :MAX_FIELD, :CHALLENGE, :Discovery, :BoundSigner, :StrictObject

      def initialize(person_server:, resource_id:, request_origin:, private_key:, agent_token:,
                     trusted_agent_providers:, transport: nil, clock: nil, monotonic_clock: nil,
                     fetch_budget: nil)
        unless IssuerKeys.valid_issuer?(person_server) && IssuerKeys.valid_issuer?(resource_id) &&
               request_origin.instance_of?(String) && request_origin.start_with?("https://") &&
               (authority = request_origin.delete_prefix("https://")) == RequestPolicy.canonical_authority(authority)
          raise ArgumentError, "configure exact PS and Resource identifiers and an HTTPS Resource origin"
        end

        @server, @resource, @origin, @authority = [person_server, resource_id, request_origin, authority].map { |v| v.b.freeze }
        @clock, @monotonic_clock = clock || -> { Time.now.to_i }, monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @private_key = private_key
        @budget = fetch_budget || PersonIdentity::Discovery::FetchBudget.new(@monotonic_clock)
        fail_with(:invalid_agent_token) unless agent_token.instance_of?(String) && agent_token.bytesize.between?(1, MAX_TOKEN)
        wire = agent_token.b.freeze
        @ps_signer = Signer.new(authority: @server.delete_prefix("https://"), private_key:, agent_token: wire,
                                clock: method(:epoch))
        verifier = Verifier.new(trusted_issuers: trusted_agent_providers, transport:, clock: method(:epoch),
                                monotonic_clock:, fetch_budget: @budget)
        _, _, _, @agent_expires, = verifier.send(:agent_token, wire)
        claims = object(Base64.urlsafe_decode64(wire.split(".").fetch(1)))
        fail_with(:person_server_mismatch) unless claims["ps"] == @server
        fail_with(:unsupported_delegation) if claims.key?("parent_agent")
        @ps_keys = Discovery.new(trusted_person_servers: [@server], transport:, monotonic_clock:, fetch_budget: @budget)
        @resource_keys = Discovery.new(trusted_person_servers: [@resource], resource_metadata: true, transport:,
                                       monotonic_clock:, fetch_budget: @budget)
        initialize_profile(transport)
        freeze
      rescue Signer::Error => error
        fail_with(error.code)
      rescue IssuerKeys::Unavailable
        fail_with(:key_unavailable)
      rescue IssuerKeys::InvalidIssuer, Verifier.const_get(:Rejection, false)
        fail_with(:invalid_agent_token)
      end

      # Reuse the existing Person Identity client's trust and cache without
      # exporting raw tokens or consuming the shared key-fetch budget twice.
      def self.from_person_identity(agent:, resource_id:)
        raise ArgumentError, "provide an AAuth Person Identity client" unless agent.instance_of?(PersonIdentity::Agent)

        context = agent.send(:authorization_context, resource_id)
        allocate.tap { |planner| planner.send(:initialize_from_person_identity, agent, context) }
      rescue PersonIdentity::Agent::Error => error
        raise Error.new(error.code), cause: nil
      end

      # The caller obtains a compact Person token from its trusted PS. This
      # verifies it and the current key before producing a Resource credential.
      def person_credential(compact)
        if compact.instance_of?(PersonIdentity::Agent::Credential)
          fail_with(:invalid_person_token) unless @identity_agent && compact.send(:agent).equal?(@identity_agent) &&
            compact.resource_id == @resource

          compact = compact.send(:compact)
        end
        wire = token_wire(compact)
        proof = verify(wire, :person)
        fail_with(:invalid_person_token) if proof.expires_at > @agent_expires
        fail_with(:agent_token_expired) if epoch >= @agent_expires
        credential(wire, proof)
      rescue Token::Rejected, Signer::Error => error
        fail_with(error.code)
      end

      def prepare(credential:, method:, target:, body: nil)
        check_credential(credential)
        request = credential.send(:signer).sign_request(method:, target:, body:)
        Attempt.send(:new, agent: self, credential:, request:)
      rescue Token::Rejected, Signer::Error => error
        fail_with(error.code)
      end

      # Response must describe the exact Attempt and effective verified origin.
      # allowed_scopes comes from app policy, not the challenge or user input.
      def begin_authorization(attempt:, response:, allowed_scopes:, interaction: false)
        fail_with(:invalid_attempt) unless attempt.instance_of?(Attempt) && attempt.send(:agent).equal?(self)
        fail_with(:invalid_capability) unless interaction.equal?(true) || interaction.equal?(false)
        match_response(response, attempt.request, @origin)
        fail_with(:payment_not_supported) if response.status == 402
        fail_with(:invalid_requirement) unless resource_challenge_status?(response.status) && !has_field?(response, "aauth-access")
        raw = field(response, "aauth-requirement")
        match = CHALLENGE.match(raw) if raw
        fail_with(:invalid_requirement) unless match
        fail_with(:attempt_consumed) unless attempt.send(:claim)

        credential = attempt.send(:credential)
        presented = check_credential(credential)
        compact = token_wire(match[1])
        resource_token = verify(compact, :resource)
        bind_presentation(resource_token, presented)
        allowed = scope_array(allowed_scopes)
        fail_with(:scope_not_allowed) unless (resource_token.scopes - allowed).empty?
        hold = nil
        if response.status == 202
          hold = resource_wait(response, initial: true)
          fail_with(:invalid_pending_response) unless hold.pending?
        elsif has_field?(response, "location")
          fail_with(:invalid_requirement)
        end

        target = (@ps_endpoints || @ps_keys).auth_endpoint(@server)
        verify_exchange_time(resource_token, presented)
        payload = {"resource_token" => compact, "presented_token" => credential.send(:compact)}
        payload["capabilities"] = ["interaction"] if interaction
        request = ps_request(method: "POST", target:, body: JSON.generate(payload))
        exchange_class.send(:new, agent: self, attempt:, request:, resource_token:, presented:, interaction:, hold:)
      rescue Token::Rejected, Signer::Error, ResourceManaged::Response::Error => error
        fail_with(error.code)
      rescue Discovery::Unavailable
        fail_with(:person_server_unavailable)
      rescue Discovery::InvalidIssuer
        fail_with(:invalid_person_server_metadata)
      end

      private

      attr_reader :server, :origin

      def initialize_from_person_identity(agent, context)
        @identity_agent = agent
        @server, @resource, @authority = context.values_at(:server, :resource, :authority)
        @origin = "https://#{@authority}".freeze
        @private_key, @ps_signer, @agent_expires = context.values_at(:private_key, :signer, :agent_expires)
        @clock, @monotonic_clock, @budget = context.values_at(:clock, :monotonic_clock, :budget)
        transport = context.fetch(:transport)
        @ps_keys = context.fetch(:metadata)
        @ps_endpoints = Discovery.new(trusted_person_servers: [@server], transport:,
                                      monotonic_clock: @monotonic_clock, fetch_budget: @budget)
        @resource_keys = Discovery.new(trusted_person_servers: [@resource], resource_metadata: true, transport:,
                                       monotonic_clock: @monotonic_clock, fetch_budget: @budget)
        initialize_profile(transport)
        freeze
      end

      def initialize_profile(_transport); end

      def resource_challenge_status?(status) = [401, 202].include?(status)

      def exchange_class = Exchange

      def bind_presentation(challenge, presented)
        Token.bind_presentation(challenge, presented)
      end

      def bind_grant(grant, challenge:, presented:)
        Token.bind_grant(grant, challenge:, presented:, agent_expires_at: @agent_expires)
      end

      def ps_request(method:, target:, body: nil)
        @ps_signer.sign_request(method:, target:, body:)
      rescue Signer::Error => error
        fail_with(error.code)
      end

      def scope_array(value)
        unless value.instance_of?(Array) && value.size.between?(1, 32) &&
               value.all? { |scope| scope.instance_of?(String) && scope.bytesize <= 96 }
          fail_with(:invalid_scope)
        end
        parsed = Token.scope_list(value.join(" "))
        fail_with(:invalid_scope) unless value == parsed
        parsed
      end

      def epoch
        value = @clock.call
        value = value.to_i if value.instance_of?(Time)
        fail_with(:invalid_clock) unless value.instance_of?(Integer) && value.between?(0, (2**53) - 1)
        value
      rescue Error
        raise
      rescue StandardError
        fail_with(:invalid_clock)
      end

      def tick
        value = @monotonic_clock.call
        fail_with(:invalid_clock) unless (value.instance_of?(Integer) || value.instance_of?(Float)) && value.finite? && value >= 0
        value
      rescue Error
        raise
      rescue StandardError
        fail_with(:invalid_clock)
      end

      def fail_with(code) = raise(Error.new(code), cause: nil)

      def match_response(response, request, origin)
        unless response.instance_of?(Response) && request && response.request.equal?(request) && response.origin == origin
          fail_with(:unmatched_response)
        end
      end

      def field(response, key)
        matching = response.headers.select { |name, _| name.casecmp?(key) }
        return if matching.empty?
        fail_with(:invalid_response) unless matching.size == 1

        value = matching.values.first
        value = value.first if value.instance_of?(Array) && value.size == 1
        unless value.instance_of?(String) && value.bytesize <= MAX_FIELD &&
               /\A[\x09\x20-\x7e]*\z/.match?(value)
          fail_with(:invalid_response)
        end
        value.strip
      end

      def has_field?(response, key) = response.headers.keys.any? { |name| name.casecmp?(key) }

      def token_wire(value)
        fail_with(:invalid_jwt) unless value.instance_of?(String) && value.bytesize.between?(1, MAX_TOKEN)
        value.b.freeze
      end

      def object(value)
        fail_with(:invalid_response) unless value.instance_of?(String) && value.bytesize <= MAX_FIELD
        value = value.dup.force_encoding(Encoding::UTF_8)
        fail_with(:invalid_response) unless value.valid_encoding?

        object = JSON.parse(value, object_class: StrictObject, max_nesting: 16, allow_duplicate_key: false)
        fail_with(:invalid_response) unless object.instance_of?(StrictObject)
        object
      rescue JSON::ParserError
        fail_with(:invalid_response)
      end

      def verify(compact, kind)
        issuer, audience, keys = kind == :resource ? [@resource, @server, @resource_keys] : [@server, @resource, @ps_keys]
        Token.verify(compact, kind:, issuer:, audience:, resolver: keys.method(:resolve), clock: method(:epoch))
      end

      def credential(wire, proof)
        signer = BoundSigner.new(authority: @authority, private_key: @private_key, compact: wire, proof:,
                                 clock: method(:epoch))
        Credential.send(:new, agent: self, compact: wire, proof:, signer:)
      end

      def check_credential(credential)
        unless credential.instance_of?(Credential) && credential.send(:agent).equal?(self)
          fail_with(:invalid_credential)
        end
        proof = credential.send(:proof)
        Token.recheck(proof, clock: method(:epoch))
        proof
      end

      def verify_exchange_time(challenge, presented)
        fail_with(:agent_token_expired) if epoch >= @agent_expires
        Token.recheck(presented, clock: method(:epoch))
        Token.recheck(challenge, clock: method(:epoch))
      end

      def accept(response, challenge:, presented:)
        fail_with(:invalid_response) if %w[aauth-access aauth-requirement location].any? { |key| has_field?(response, key) }
        type = field(response, "content-type")
        fail_with(:invalid_response) unless type&.split(";", 2)&.first&.strip&.casecmp?("application/json")

        wire = token_wire(object(response.body)["auth_token"])
        grant = verify(wire, :auth)
        bind_grant(grant, challenge:, presented:)
        verify_exchange_time(challenge, presented)
        Token.recheck(grant, clock: method(:epoch))
        credential(wire, grant)
      end

      def resource_wait(response, initial: false, prior_interval: nil)
        if !initial && %w[aauth-access aauth-requirement].any? { |key| has_field?(response, key) }
          fail_with(:unsupported_requirement)
        end
        headers = initial ? response.headers.reject { |key, _| key.casecmp?("aauth-requirement") } : response.headers
        ResourceManaged::Response.parse(origin: @origin, request_target: response.request.target,
                                        status: response.status, headers:, body: response.body, prior_interval:)
      end

      def step(state, error: nil, retry_after: nil, interaction_url: nil, interaction_code: nil,
               credential: nil, delivery: nil, response: nil, attempt: nil)
        Step.new(state:, error:, retry_after:, interaction_url:, interaction_code:, credential:, delivery:, response:, attempt:)
      end

      class Exchange
        include Handle

        def initialize(agent:, attempt:, request:, resource_token:, presented:, interaction:, hold:)
          @agent, @attempt, @request, @challenge, @presented, @interaction, @hold =
            agent, attempt, request, resource_token, presented, interaction, hold
          @lock = Mutex.new
          @deadline = @agent.send(:tick) + MAX_PENDING
          @hold_due = @agent.send(:tick) + hold.retry_after if hold
        end
        private_class_method :new

        def request = @lock.synchronize { @request }

        def receive(response:)
          @lock.synchronize do
            @agent.send(:match_response, response, @request, @agent.send(:server))
            sent, @request = @request, nil
            @poll_target = nil
            check_time
            if response.status == 200
              credential = @agent.send(:accept, response, challenge: @challenge, presented: @presented)
              check_time
              unless (@challenge.scopes - credential.scopes).empty?
                return @agent.send(:step, :scope_reduced, credential:, error: :scope_reduced)
              end
              delivery = Delivery.send(:new, agent: @agent, credential:, original: @attempt.request,
                                       hold: @hold, hold_due: @hold_due, deadline: @deadline)
              return @agent.send(:step, :authorized, credential:, delivery:)
            end
            @agent.send(:fail_with, :invalid_pending_response) if response.status == 202 && !@agent.send(:has_field?, response, "location")
            @agent.send(:fail_with, :invalid_response) if @agent.send(:has_field?, response, "aauth-access")
            wire = read_wait(response, sent)
            return wait_step(wire) if wire.pending?

            state = %i[denied expired gone unavailable].include?(wire.state) ? wire.state : :error
            @agent.send(:step, state, error: wire.error || :no_auth_token)
          end
        rescue Error => error
          raise if error.code == :unmatched_response

          terminal(error)
        rescue Token::Rejected, ResourceManaged::Response::Error => error
          terminal(error)
        end

        def poll_request
          @lock.synchronize do
            @agent.send(:fail_with, :not_pending) unless @poll_target && !@request
            check_time
            check_poll_allowed
            @agent.send(:fail_with, :poll_too_early) if @agent.send(:tick) < @eligible

            @request = @agent.send(:ps_request, method: "GET", target: @poll_target)
          end
        rescue Token::Rejected => error
          @agent.send(:fail_with, error.code)
        end

        private

        def read_wait(response, sent)
          ResourceManaged::Response.parse(origin: @agent.send(:server), request_target: sent.target,
                                          status: response.status, headers: response.headers, body: response.body,
                                          prior_interval: sent.method == "GET" ? @interval : nil)
        end

        def wait_step(wire)
          if wire.state == :interaction && !@interaction
            return @agent.send(:step, :unsupported, error: :interaction_not_enabled)
          end
          @eligible = @agent.send(:tick) + wire.retry_after
          @agent.send(:fail_with, :expired_acquisition) if @eligible >= @deadline
          @poll_target, @interval = wire.poll_target, wire.retry_after
          @agent.send(:step, wire.state, retry_after: @interval, interaction_url: wire.interaction_url,
                      interaction_code: wire.interaction_code)
        end

        def check_poll_allowed; end

        def check_time
          @agent.send(:fail_with, :expired_acquisition) if @agent.send(:tick) >= @deadline
          @agent.send(:verify_exchange_time, @challenge, @presented)
        end

        def terminal(error)
          expired = %i[expired_acquisition expired_jwt agent_token_expired].include?(error.code)
          @agent.send(:step, expired ? :expired : :error, error: error.code)
        end
      end

      class Delivery
        include Handle

        def initialize(agent:, credential:, original:, hold:, hold_due:, deadline:)
          @agent, @credential, @original, @hold, @due, @deadline =
            agent, credential, original, hold, hold_due, deadline
          @interval, @poll_target = hold.retry_after, hold.poll_target if hold
          @finished, @attempt, @lock = false, nil, Mutex.new
        end
        private_class_method :new

        def mode = @hold ? :held_resource : :explicit_retry

        # Dispatch is caller-controlled. Explicit retry builds exactly one
        # same-target/same-body request; a held invocation builds only GET.
        def next_attempt
          @lock.synchronize do
            @agent.send(:fail_with, :not_pending) if @finished || @attempt
            @agent.send(:fail_with, :expired_acquisition) if @agent.send(:tick) >= @deadline
            if @hold
              @agent.send(:fail_with, :poll_too_early) if @agent.send(:tick) < @due
              @attempt = @agent.prepare(credential: @credential, method: "GET", target: @poll_target)
            else
              @attempt = @agent.prepare(credential: @credential, method: @original.method,
                                        target: @original.target, body: @original.body)
              @finished = true
            end
            @attempt
          end
        end

        # Only for Resource-held results: if authenticated transport reports
        # the response was lost, a fresh signed GET can check the retained
        # result. No return to the original request, including on timeout.
        def mark_poll_response_lost
          @lock.synchronize do
            @agent.send(:fail_with, :not_pending) unless @hold && !@finished && @attempt
            @due = @agent.send(:tick) + @interval
            @attempt = nil
          end
          nil
        end

        def receive(response:)
          @lock.synchronize do
            @agent.send(:match_response, response, @attempt&.request, @agent.send(:origin))
            sent, @attempt = @attempt, nil
            return @agent.send(:step, :resource_result, response:, attempt: sent) unless @hold

            @finished = true
            @agent.send(:fail_with, :expired_acquisition) if @agent.send(:tick) >= @deadline
            @agent.send(:check_credential, @credential)
            # Preserve the exact signed poll attempt for authenticated
            # step-up. A later explicit retry still retries only this GET.
            if [401, 202].include?(response.status) && @agent.send(:has_field?, response, "aauth-requirement")
              return @agent.send(:step, :resource_requirement, response:, attempt: sent)
            end
            wire = @agent.send(:resource_wait, response, prior_interval: @interval)
            if wire.pending?
              @poll_target, @interval = wire.poll_target, wire.retry_after
              @due = @agent.send(:tick) + @interval
              @finished = false
              return @agent.send(:step, wire.state, retry_after: @interval)
            end

            # An application 202 without Location is terminal, exactly alike
            # to other returned application responses.
            @agent.send(:step, :resource_result, response:)
          end
        rescue Error => error
          raise if error.code == :unmatched_response

          @agent.send(:step, :error, error: error.code)
        rescue ResourceManaged::Response::Error, Token::Rejected => error
          @agent.send(:step, :error, error: error.code)
        end
      end
    end
  end
end
