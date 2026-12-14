# frozen_string_literal: true

require "uri"
require_relative "../signer"
require_relative "../verifier"
require_relative "../resource_managed/response"
require_relative "token_verifier"

module AAuth
  module PersonIdentity
    # Plans signed HTTP exchanges. The caller owns trusted HTTPS transport,
    # credential storage across processes, and displaying any user interaction.
    class Agent
      class Error < StandardError
        attr_reader :code

        def initialize(code) = (@code = code; super(code.to_s))
      end

      module Redacted
        def inspect = "#<#{self.class} [redacted]>"
        def to_s = inspect
        def pretty_print(printer) = printer.text(inspect)
        def as_json(*) = raise(TypeError, "Person Identity object is not serializable")
        def to_json(*) = raise(TypeError, "Person Identity object is not serializable")
        def marshal_dump = raise(TypeError, "Person Identity object is not serializable")
        def encode_with(*) = raise(TypeError, "Person Identity object is not serializable")
        def initialize_copy(*) = raise(TypeError, "Person Identity object is not copyable")
      end
      private_constant :Redacted
      include Redacted

      # Construct from the trusted transport's actual request and effective
      # HTTPS origin after verified TLS. Never fabricate this from user input.
      class Response
        include Redacted
        attr_reader :request, :origin, :status, :headers, :body

        def initialize(request:, origin:, status:, headers:, body:)
          unless request.instance_of?(Signer::SignedRequest) && origin.instance_of?(String) &&
                 origin.bytesize <= 300 && status.instance_of?(Integer) && status.between?(200, 599) &&
                 headers.instance_of?(Hash) && headers.size <= 128 &&
                 (body.nil? || (body.instance_of?(String) && body.bytesize <= 16_384))
            raise Error.new(:invalid_response)
          end

          @request, @origin, @status, @body = request, origin.b.freeze, status, body&.b&.freeze
          @header_bytes = 0
          @headers = headers.to_h do |name, value|
            unless name.instance_of?(String) && name.bytesize <= 128
              raise Error.new(:invalid_response)
            end
            charge_header_bytes(name)
            [name.b.freeze, value.instance_of?(Array) ? snapshot_array(value) : snapshot_value(value)]
          end.freeze
          @header_bytes = nil
          freeze
        end

        private

        def snapshot_array(values)
          raise Error.new(:invalid_response) unless values.size <= 16

          values.map { |value| snapshot_value(value) }.freeze
        end

        def snapshot_value(value)
          raise Error.new(:invalid_response) unless value.instance_of?(String) && value.bytesize <= 16_384

          charge_header_bytes(value)
          value.b.freeze
        end

        def charge_header_bytes(string)
          @header_bytes += string.bytesize
          raise Error.new(:invalid_response) if @header_bytes > 65_536
        end
      end

      class Credential
        include Redacted
        attr_reader :resource_id, :expires_at

        def initialize(agent:, resource_id:, signer:, expires_at:, compact:)
          @agent, @resource_id, @signer, @expires_at, @compact = agent, resource_id, signer, expires_at, compact
          freeze
        end
        private_class_method :new

        private

        attr_reader :agent, :signer, :compact
      end

      Step = Data.define(:state, :credential, :retry_after, :interaction_url, :interaction_code, :error) do
        include Redacted

        def pending? = %i[pending interaction approval interacting backoff].include?(state)
      end

      # Shares bound HTTPS and role metadata rules with the token verifier.
      class EndpointDiscovery < Discovery
        def initialize(**options)
          super
          @endpoint_lock = Mutex.new
          @endpoint_cache = {}
        end

        def person_endpoint(issuer)
          raise InvalidIssuer unless @entries.key?(issuer)

          @endpoint_lock.synchronize do
            cached = @endpoint_cache[issuer]
            return cached[0] if cached && @clock.call < cached[1]

            @endpoint_cache.delete(issuer)
            metadata, expires_at, cacheable = fetch_json(issuer + PATH)
            raise IssuerMissing unless metadata.key?("issuer")
            raise IssuerMismatch unless metadata["issuer"] == issuer

            same_origin_endpoint!(metadata["jwks_uri"], issuer, allow_query: true)
            %w[person_token_endpoint auth_token_endpoint].each do |field|
              same_origin_endpoint!(metadata[field], issuer, allow_query: false)
            end
            target = IssuerKeys.https_uri(metadata.fetch("person_token_endpoint")).request_uri.freeze
            if cacheable
              raise Unavailable unless @clock.call < expires_at

              @endpoint_cache[issuer] = [target, expires_at].freeze
            end
            target
          end
        end
      end
      private_constant :EndpointDiscovery

      # Internal signer subtype only accepts a Person proof created by the
      # trusted verification path below. Existing Signer continues to accept
      # only Agent Tokens through its public constructor.
      class PersonSigner < Signer
        def initialize(authority:, private_key:, compact:, proof:, clock:)
          @proof = proof
          super(authority:, private_key:, agent_token: compact, clock:)
        end

        private

        def check_token(compact, public_key)
          bound = OpenSSL::ASN1.decode(@proof.http_key.public_to_der).value.fetch(1).value
          reject(:key_mismatch) unless OpenSSL.fixed_length_secure_compare(bound, public_key)

          result = [compact, @proof.expires_at, @proof.not_before]
          @proof = nil
          result
        end
      end
      private_constant :PersonSigner

      MAX_RESOURCES = 128
      REFRESH_MARGIN = 300
      MAX_PENDING_SECONDS = 1200
      PROBLEMS = {
        400 => {"invalid_request" => :invalid_request}.freeze,
        403 => {"denied" => :denied, "abandoned" => :abandoned, "revoked" => :revoked,
                "user_unreachable" => :user_unreachable}.freeze,
        408 => {"expired" => :expired}.freeze,
        410 => {"invalid_code" => :invalid_code, "gone" => :gone}.freeze,
        429 => {"slow_down" => :slow_down}.freeze,
        500 => {"server_error" => :server_error}.freeze
      }.freeze
      private_constant :PROBLEMS

      def initialize(person_server:, private_key:, agent_token:, trusted_agent_providers:, resources:,
                     transport: nil, clock: nil, monotonic_clock: nil, fetch_budget: nil)
        unless IssuerKeys.valid_issuer?(person_server) && resources.instance_of?(Hash) &&
               resources.size.between?(1, MAX_RESOURCES)
          raise ArgumentError, "canonical person_server and resource mapping required"
        end

        @server = person_server.b.freeze
        @resources = resources.to_h do |identifier, origin|
          host = origin.delete_prefix("https://") if origin.instance_of?(String) && origin.start_with?("https://")
          unless IssuerKeys.valid_issuer?(identifier) && host && RequestPolicy.canonical_authority(host) == host
            raise ArgumentError, "canonical HTTPS resource mapping required"
          end
          [identifier.b.freeze, host.b.freeze]
        end.freeze
        @clock = clock || -> { Time.now.to_i }
        @monotonic_clock = monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @private_key = private_key
        @transport = transport
        @fetch_budget = fetch_budget || Discovery::FetchBudget.new(@monotonic_clock)
        @credentials, @generations, @lock = {}, {}, Mutex.new
        reject(:invalid_agent_token) unless agent_token.instance_of?(String) && agent_token.bytesize <= 8192
        compact = agent_token.b.freeze
        @ps_signer = Signer.new(authority: @server.delete_prefix("https://"), private_key:,
                               agent_token: compact, clock: method(:epoch))
        # Verify issuer signature using the same AP validation as Verifier
        # before trusting any parsed claim, including the PS designation.
        verifier = Verifier.new(trusted_issuers: trusted_agent_providers, transport:,
                               clock: method(:epoch), monotonic_clock:, fetch_budget: @fetch_budget)
        _, _, _, @agent_expiry, = verifier.send(:agent_token, compact)
        claims = object(Base64.urlsafe_decode64(compact.split(".").fetch(1)))
        reject(:person_server_mismatch) unless claims["ps"] == @server
        reject(:unsupported_delegation) if claims.key?("parent_agent")
        @metadata = EndpointDiscovery.new(trusted_person_servers: [@server], transport:,
                                          monotonic_clock:, fetch_budget: @fetch_budget)
        @person_verifiers = @resources.to_h do |identifier, _|
          [identifier, TokenVerifier.new(resource_id: identifier, trusted_person_servers: [@server],
                                         revocation: ->(*) { :active }, transport:,
                                         monotonic_clock:, clock: method(:epoch), key_resolver: @metadata)]
        end.freeze
        freeze
      rescue Signer::Error => error
        reject(error.code)
      rescue IssuerKeys::Unavailable
        reject(:key_unavailable)
      rescue IssuerKeys::InvalidIssuer, Verifier.const_get(:Rejection, false)
        reject(:invalid_agent_token)
      end

      # Cache boundary is the immutable Agent configuration and exact Resource.
      # The SDK requests refresh at five minutes but does not perform it.
      def cached_credential(resource_id:)
        identifier = validate_resource(resource_id)
        at = epoch
        @lock.synchronize do
          credential = @credentials[identifier]
          credential if credential && credential.expires_at - at > REFRESH_MARGIN
        end
      end

      def begin_acquisition(resource_id:, interaction: false)
        identifier = validate_resource(resource_id)
        reject(:invalid_capability) unless interaction.equal?(true) || interaction.equal?(false)

        reject(:agent_token_expired) unless epoch < @agent_expiry
        target = @metadata.person_endpoint(@server)
        payload = {"resource" => identifier}
        payload["capabilities"] = ["interaction"] if interaction
        request = @ps_signer.sign_request(method: "POST", target:, body: JSON.generate(payload))
        generation = @lock.synchronize { @generations[identifier] = Object.new.freeze }
        Exchange.send(:new, agent: self, identifier:, interaction:, request:, generation:)
      rescue Signer::Error => error
        reject(error.code)
      rescue Discovery::Unavailable
        reject(:person_server_unavailable)
      rescue Discovery::InvalidIssuer
        reject(:invalid_person_server_metadata)
      end

      def sign_request(credential:, method:, target:, body: nil)
        reject(:invalid_person_credential) unless credential.instance_of?(Credential) &&
                                                  credential.send(:agent).equal?(self)
        credential.send(:signer).sign_request(method:, target:, body:)
      rescue Signer::Error => error
        reject(error.code == :agent_token_expired ? :person_token_expired : error.code)
      end

      def self.person_token_required?(status:, headers:)
        return false unless status == 401 && headers.instance_of?(Hash) && headers.size <= 128

        matches = headers.select { |name, _| name.instance_of?(String) && name.casecmp?("aauth-requirement") }
        return false unless matches.size == 1
        value = matches.values.first
        value = value.first if value.instance_of?(Array) && value.size == 1
        return false unless value.instance_of?(String) && value.bytesize <= 8192

        # Compare using the existing parser's strict field semantics; it
        # recognizes no Person requirement, so parse this typed field here.
        dictionary = Fast::SFV.parse_dict(value.strip)
        item = dictionary["requirement"]
        names = value.gsub(/"(?:[^"\\]|\\["\\])*"/, "").split(",")
        names.count { |name| name.strip.match?(/\Arequirement(?:[=; ]|\z)/) } == 1 &&
          item.is_a?(Fast::SFV::Item) && item.value.is_a?(Fast::SFV::Token) && item.value == "person-token"
      rescue Fast::SFV::ParseError, ArgumentError
        false
      end

      private

      def validate_resource(identifier)
        reject(:untrusted_resource) unless identifier.instance_of?(String) && identifier.bytesize <= 261

        snapshot = identifier.b.freeze
        reject(:untrusted_resource) unless @resources.key?(snapshot)
        snapshot
      end

      def epoch
        value = @clock.call
        value = value.to_i if value.instance_of?(Time)
        reject(:invalid_clock) unless value.instance_of?(Integer) && value.between?(0, 999_999_999_999_999)
        value
      rescue Error
        raise
      rescue StandardError
        reject(:invalid_clock)
      end

      def tick
        value = @monotonic_clock.call
        reject(:invalid_clock) unless (value.instance_of?(Float) || value.instance_of?(Integer)) && value.finite? && value >= 0
        value
      rescue Error
        raise
      rescue StandardError
        reject(:invalid_clock)
      end

      class UniqueObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate member" if key?(key)

          super
        end
      end
      private_constant :UniqueObject

      def object(bytes)
        reject(:invalid_response) unless bytes.instance_of?(String) && bytes.bytesize <= 16_384

        json = bytes.dup.force_encoding(Encoding::UTF_8)
        reject(:invalid_response) unless json.valid_encoding?
        result = JSON.parse(json, object_class: UniqueObject, allow_duplicate_key: false, max_nesting: 16)
        reject(:invalid_response) unless result.instance_of?(UniqueObject)
        result
      rescue JSON::ParserError
        reject(:invalid_response)
      end

      def accept_credential(response, identifier, generation, deadline)
        reject(:expired_acquisition) unless epoch < @agent_expiry
        compact = object(response.body)["person_token"]
        proof = @person_verifiers.fetch(identifier).verify(compact)
        reject(:invalid_person_token) if proof.expires_at > @agent_expiry || epoch >= @agent_expiry

        signer = PersonSigner.new(authority: @resources.fetch(identifier), private_key: @private_key,
                                  compact: compact.b.freeze, proof:, clock: method(:epoch))
        credential = Credential.send(:new, agent: self, resource_id: identifier, signer:, expires_at: proof.expires_at,
                                     compact: compact.b.freeze)
        @lock.synchronize do
          reject(:superseded_acquisition) unless @generations[identifier].equal?(generation)
          reject(:expired_acquisition) if tick >= deadline || epoch >= @agent_expiry || epoch >= proof.expires_at
          @credentials[identifier] = credential
        end
        credential
      rescue TokenVerifier::Rejection => error
        reject(error.code == :key_unavailable ? :person_server_unavailable : :invalid_person_token)
      rescue Signer::Error => error
        reject(error.code)
      end

      def problem_code(response)
        allowed = PROBLEMS[response.status]
        return unless allowed && response.body

        types = response.headers.select { |name, _| name.casecmp?("content-type") }
        return unless types.size == 1
        field = types.values.first
        field = field.first if field.instance_of?(Array) && field.size == 1
        return unless field.instance_of?(String) && field.split(";", 2).first&.strip&.casecmp?("application/problem+json")

        allowed[object(response.body)["error"]]
      rescue Error
        nil
      end

      # Internal bridge: the optional PS authorization planner reuses this
      # already verified Agent credential, clocks and key-cache budget. The
      # application never receives a raw Person Token from this bridge.
      def authorization_context(resource_id)
        identifier = validate_resource(resource_id)
        reject(:agent_token_expired) unless epoch < @agent_expiry
        {server: @server, resource: identifier, authority: @resources.fetch(identifier),
         private_key: @private_key, signer: @ps_signer, agent_expires: @agent_expiry,
         clock: @clock, monotonic_clock: @monotonic_clock, budget: @fetch_budget,
         transport: @transport, metadata: @metadata}.freeze
      end

      def reject(code) = raise(Error.new(code), cause: nil)

      attr_reader :server

      def sign_poll(target) = @ps_signer.sign_request(method: "GET", target:)

      def current_exchange?(identifier, generation)
        @lock.synchronize { @generations[identifier].equal?(generation) }
      end

      class Exchange
        include Redacted

        def initialize(agent:, identifier:, interaction:, request:, generation:)
          @agent, @identifier, @interaction, @generation = agent, identifier, interaction, generation
          @request, @lock = request, Mutex.new
          @deadline = @agent.send(:tick) + MAX_PENDING_SECONDS
        end
        private_class_method :new

        def request = @lock.synchronize { @request }

        def receive(response:)
          @lock.synchronize do
            server = @agent.send(:server)
            unless response.instance_of?(Response) && @request && response.request.equal?(@request) &&
                   response.origin == server
              @agent.send(:reject, :unmatched_response)
            end

            request = @request
            @request = nil
            @poll_target = nil
            unless @agent.send(:current_exchange?, @identifier, @generation)
              return step(:error, error: :superseded_acquisition)
            end
            return step(:expired, error: :expired_acquisition) if @agent.send(:tick) >= @deadline
            if response.headers.keys.any? { |name| name.casecmp?("aauth-access") }
              @agent.send(:reject, :invalid_response)
            end
            if response.status == 200
              if response.headers.keys.any? { |name| name.casecmp?("aauth-requirement") }
                @agent.send(:reject, :invalid_response)
              end
              credential = @agent.send(:accept_credential, response, @identifier, @generation, @deadline)
              return step(:complete, credential:)
            end

            wire = ResourceManaged::Response.parse(origin: server, request_target: request.target,
                                                   status: response.status, headers: response.headers, body: response.body,
                                                   prior_interval: request.method == "GET" ? @interval : nil)
            if wire.pending?
              if wire.state == :interaction && !@interaction
                return step(:unsupported, error: :interaction_not_enabled)
              end
              @eligible_at = @agent.send(:tick) + wire.retry_after
              return step(:expired, error: :expired_acquisition) if @eligible_at >= @deadline

              @poll_target, @interval = wire.poll_target, wire.retry_after
              return step(wire.state, retry_after: @interval, interaction_url: wire.interaction_url,
                                      interaction_code: wire.interaction_code)
            end

            state = case wire.state
                    when :denied then :refused
                    when :expired, :gone, :unavailable then wire.state
                    else wire.error == :unsupported_requirement ? :unsupported : :error
                    end
            step(state, error: @agent.send(:problem_code, response) || wire.error || :no_person_token)
          end
        rescue ResourceManaged::Response::Error => error
          step(:error, error: error.code)
        rescue Error => error
          raise if error.code == :unmatched_response

          step(error.code == :expired_acquisition ? :expired : :error, error: error.code)
        end

        def poll_request
          @lock.synchronize do
            @agent.send(:reject, :not_pending) unless @poll_target && !@request
            at = @agent.send(:tick)
            @agent.send(:reject, :expired_acquisition) if at >= @deadline
            unless @agent.send(:current_exchange?, @identifier, @generation)
              @agent.send(:reject, :superseded_acquisition)
            end
            @agent.send(:reject, :poll_too_early) if at < @eligible_at

            @request = @agent.send(:sign_poll, @poll_target)
          end
        rescue Signer::Error => error
          @agent.send(:reject, error.code)
        end

        private

        def step(state, credential: nil, retry_after: nil, interaction_url: nil, interaction_code: nil, error: nil)
          Step.new(state:, credential:, retry_after:, interaction_url:, interaction_code:, error:)
        end
      end
    end
  end
end
