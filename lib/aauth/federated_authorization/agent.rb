# frozen_string_literal: true

require_relative "../ps_authorization/agent"
require_relative "discovery"
require_relative "response"

module AAuth
  module FederatedAuthorization
    # Authenticated-transport planner for one explicit (PS, AS, Resource)
    # relationship. The Agent only contacts the PS and Resource; it does not
    # follow AS machine URLs or send/retry business requests on its own.
    class Agent < PSAuthorization::Agent
      Token = PSAuthorization.const_get(:Token, false)
      private_constant :Token

      attr_reader :access_server

      def initialize(person_server:, access_server:, resource_id:, request_origin:, resource_hold: false, **options)
        configure_access_server(access_server, person_server, resource_id, request_origin, resource_hold)
        super(person_server:, resource_id:, request_origin:, **options)
      end

      # Consume a credential from exactly this Person Identity client without
      # exposing its token or rebuilding its AP/PS resolver state.
      def self.from_person_identity(agent:, resource_id:, access_server:, resource_hold: false)
        raise ArgumentError, "provide an AAuth Person Identity client" unless agent.instance_of?(PersonIdentity::Agent)

        context = agent.send(:authorization_context, resource_id)
        allocate.tap do |planner|
          planner.send(:configure_access_server, access_server, context.fetch(:server), context.fetch(:resource),
                       "https://#{context.fetch(:authority)}", resource_hold)
          planner.send(:initialize_from_person_identity, agent, context)
        end
      rescue PersonIdentity::Agent::Error => error
        raise Error.new(error.code), cause: nil
      end

      # The PS may relay an AS question as untrusted presentation text.
      # Present question/options as data; only the caller chooses the answer.
      Clarification = Data.define(:question, :options, :timeout, :retry_after) do
        include Token::Redacted

        def state = :clarification
        def pending? = true
        def error = nil
        def credential = nil
        def delivery = nil
      end

      class Exchange < PSAuthorization::Agent::Exchange
        MAX_ANSWERS = 5
        MAX_ANSWER_BYTES = 4096
        private_constant :MAX_ANSWERS, :MAX_ANSWER_BYTES

        # Explicitly sign one PS-owned clarification continuation. This is
        # neither a retry of token acquisition nor an original business POST.
        # A caller must not repeat the signed request if its outcome is unknown.
        def answer_clarification(text:)
          @lock.synchronize do
            fail_with(:not_pending) unless @clarification && @poll_target && !@request
            check_time
            fail_with(:expired_acquisition) if @answer_until && @agent.send(:tick) >= @answer_until
            fail_with(:clarification_limit) if (@answers || 0) >= MAX_ANSWERS
            unless text.instance_of?(String) && text.bytesize.between?(1, MAX_ANSWER_BYTES)
              fail_with(:invalid_clarification_answer)
            end
            text = text.b.force_encoding(Encoding::UTF_8).freeze
            unless text.valid_encoding? && text.bytesize.between?(1, MAX_ANSWER_BYTES) && !text.strip.empty? &&
                   !/\x00/.match?(text) && (!@clarification.options || @clarification.options.include?(text))
              fail_with(:invalid_clarification_answer)
            end
            body = JSON.generate("action" => "clarification_response", "clarification_response" => text)
            request = @agent.send(:ps_request, method: "POST", target: @poll_target, body:)
            @answers = (@answers || 0) + 1
            @clarification = nil
            @request = request
          end
        rescue Token::Rejected => error
          fail_with(error.code)
        end

        private

        def read_wait(response, sent)
          @initial_target ||= sent.target
          wire = super
          return wire unless response.status == 202 && wire.error == :unsupported_requirement

          candidate = FederatedAuthorization::Response.parse(origin: @agent.send(:server), request_target: sent.target,
                                                        status: response.status, headers: response.headers, body: response.body)
          candidate.state == :clarification ? candidate : wire
        rescue FederatedAuthorization::Response::Error => error
          fail_with(error.code)
        end

        def wait_step(wire)
          if @initial_target == wire.poll_target || (@continuation_target && @continuation_target != wire.poll_target)
            fail_with(:invalid_location)
          end
          if wire.state == :clarification
            return @agent.send(:step, :unsupported, error: :interaction_not_enabled) unless @interaction
            fail_with(:clarification_limit) if (@answers || 0) >= MAX_ANSWERS

            @answer_until = wire.timeout && (@agent.send(:tick) + wire.timeout)
            fail_with(:expired_acquisition) if @answer_until && @agent.send(:tick) >= @answer_until
          end
          result = super
          @continuation_target = @poll_target if @poll_target
          return result unless wire.state == :clarification

          @clarification = Clarification.new(question: wire.question, options: wire.options, timeout: wire.timeout,
                                             retry_after: wire.retry_after)
        end

        def check_poll_allowed
          fail_with(:clarification_required) if @clarification
        end

        def fail_with(code) = @agent.send(:fail_with, code)
      end

      private

      def configure_access_server(access_server, person_server, resource_id, request_origin, resource_hold)
        unless IssuerKeys.valid_issuer?(access_server) &&
               ![person_server, resource_id, request_origin].include?(access_server)
          raise ArgumentError, "configure a distinct canonical HTTPS Access Server identifier"
        end

        unless resource_hold.equal?(true) || resource_hold.equal?(false)
          raise ArgumentError, "resource_hold must be true or false"
        end

        @access_server, @resource_hold = access_server.b.freeze, resource_hold
      end

      def initialize_profile(transport)
        @access_keys = Discovery.new(role: :access, trusted_issuers: [@access_server], transport:,
                                     monotonic_clock: @monotonic_clock, fetch_budget: @budget)
      end

      def resource_challenge_status?(status) = status == 401 || (@resource_hold && status == 202)

      def resource_wait(response, initial: false, prior_interval: nil)
        wire = super
        if !initial && wire.pending? && wire.poll_target != response.request.target
          fail_with(:invalid_pending_response)
        end
        wire
      end

      def exchange_class = Exchange

      def verify(compact, kind)
        case kind
        when :resource
          Token.verify(compact, kind: :federated_resource, issuer: @resource,
                                        audience: @access_server, person_server: @server,
                                        resolver: @resource_keys.method(:resolve), clock: method(:epoch))
        when :auth
          Token.verify(compact, kind: :federated_auth, issuer: @access_server,
                                        audience: @resource, person_server: @server,
                                        resolver: @access_keys.method(:resolve), clock: method(:epoch))
        else
          super
        end
      end

      def bind_presentation(challenge, presented)
        Token.bind_federated_presentation(challenge, presented, person_server: @server,
                                                            access_server: @access_server)
      end

      def bind_grant(grant, challenge:, presented:)
        Token.bind_federated_grant(grant, challenge:, presented:, agent_expires_at: @agent_expires,
                                                     person_server: @server, access_server: @access_server)
      end
    end
  end
end
