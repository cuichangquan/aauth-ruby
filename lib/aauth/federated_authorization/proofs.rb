# frozen_string_literal: true

require "securerandom"
require_relative "discovery"
require_relative "../ps_authorization/token"
require_relative "../verifier"

module AAuth
  module FederatedAuthorization
    class Error < StandardError
      attr_reader :code
      def initialize(code)
        @code = code
        super(code.to_s)
      end
    end

    # Internal exact-peer verification, common to the PS and AS boundaries.
    # Raw token material never passes into the application policy callback.
    class Proofs
      Token = PSAuthorization.const_get(:Token, false)
      private_constant :Token
      MAX_OBJ = 32_768
      MAX_TIME = (2**53) - 1

      class StrictObject < Hash
        def []=(key, value)
          raise JSON::ParserError if key?(key)
          super
        end
      end

      class Bundle
        include Token::Redacted
        attr_reader :resource, :presented, :agent
        def initialize(resource:, presented:, agent:)
          @resource, @presented, @agent = resource, presented, agent
          freeze
        end
        def initialize_copy(*) = raise(TypeError, "proof is not copyable")
      end
      private_constant :StrictObject, :Bundle

      def initialize(access_server:, person_servers:, resources:, agent_providers:, revocation:, clock: nil,
                     monotonic_clock: nil, transport: nil, fetch_budget: nil, observation_max_age: 30)
        unless IssuerKeys.valid_issuer?(access_server) && revocation.respond_to?(:call) &&
               (clock.nil? || clock.respond_to?(:call)) && (monotonic_clock.nil? || monotonic_clock.respond_to?(:call)) &&
               observation_max_age.instance_of?(Integer) && observation_max_age.between?(1, 300)
          raise ArgumentError, "configure Access Server, clocks and a fresh revocation adapter"
        end

        @access_server = access_server.b.freeze
        @person_servers, @resources, @agent_providers = [person_servers, resources, agent_providers].map { trust(_1) }
        raise ArgumentError, "PS-AS collapse is outside this profile" if @person_servers.include?(@access_server)
        @clock, @monotonic_clock = clock || -> { Time.now }, monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @revocation, @age = revocation, observation_max_age
        @budget = fetch_budget || PersonIdentity::Discovery::FetchBudget.new(@monotonic_clock)
        options = {transport:, monotonic_clock: @monotonic_clock, fetch_budget: @budget}
        @keys = {
          access: Discovery.new(role: :access, trusted_issuers: [@access_server], **options),
          person: Discovery.new(role: :person, trusted_issuers: @person_servers, **options),
          resource: Discovery.new(role: :resource, trusted_issuers: @resources, **options),
          agent: IssuerKeys.new(**options)
        }.freeze
        freeze
      end

      def endpoint = @keys[:access].auth_endpoint(@access_server)
      def person_key(issuer, kid) = @keys[:person].resolve(issuer, kid)

      def verify_agent(compact, person_server:)
        fail_with(:untrusted_person_server) unless @person_servers.include?(person_server)
        ap = allowed_issuer(compact, @agent_providers)
        proof(compact, :federated_agent, ap, nil, :agent, person_server)
      rescue Token::Rejected => error
        fail_with(error.code)
      end

      def validate(wires, person_server:, verified_agent: nil)
        fail_with(:untrusted_person_server) unless @person_servers.include?(person_server)

        ri = allowed_issuer(wires["resource_token"], @resources)
        resource = proof(wires["resource_token"], :federated_resource, ri, @access_server, :resource, person_server)
        agent = verified_agent || verify_agent(wires["agent_token"], person_server:)
        kind = Token.request_kind(wires["presented_token"])
        presented = case kind
                    when :person then proof(wires["presented_token"], kind, person_server, ri, :person, nil)
                    when :auth then proof(wires["presented_token"], :federated_auth, @access_server, ri, :access, person_server)
                    else fail_with(:invalid_presented_token)
                    end
        Token.bind_federated_presentation(resource, presented, person_server:, access_server: @access_server)
        fail_with(:invalid_agent_token) unless agent.thumbprint == resource.thumbprint
        Bundle.new(resource:, presented:, agent:)
      rescue Token::Rejected => error
        fail_with(error.code)
      end

      def grant(compact, bundle)
        ps = bundle.resource.ps
        token = proof(compact, :federated_auth, @access_server, bundle.resource.issuer, :access, ps)
        Token.bind_federated_grant(token, challenge: bundle.resource, presented: bundle.presented,
                                  agent_expires_at: bundle.agent.expires_at, person_server: ps,
                                  access_server: @access_server)
        current(bundle, extra: token)
        token
      rescue Token::Rejected => error
        fail_with(error.code)
      end

      def current(bundle, extra: nil)
        list = [bundle.resource, bundle.presented, bundle.agent, extra].compact
        list.each { Token.recheck(_1, clock: @clock) }
        # A short-lived Resource Token can still be revoked before issuance.
        list.each do |token|
          status = status_for(token)
          at = time
          unless status.instance_of?(PSAuthorization::Resource::Observation) &&
                 epoch?(status.observed_at) && epoch?(status.valid_until) &&
                 status.observed_at <= at && status.valid_until > at && at - status.observed_at <= @age
            fail_with(:revocation_unavailable)
          end
          fail_with(:revoked_jwt) if status.status == :revoked
          fail_with(:revocation_unavailable) unless status.status == :active
        end
        list.each { Token.recheck(_1, clock: @clock) }
        true
      rescue Token::Rejected => error
        fail_with(error.code)
      end

      def time
        at = @clock.call
        at = at.to_f if at.instance_of?(Time)
        fail_with(:clock_unavailable) unless (at.instance_of?(Integer) || at.instance_of?(Float)) &&
          at.finite? && at.between?(0, MAX_TIME)
        at
      rescue StandardError
        fail_with(:clock_unavailable)
      end

      def self.object(bytes, keys:)
        unless bytes.instance_of?(String) && bytes.bytesize.between?(1, MAX_OBJ)
          raise Error.new(:invalid_request), cause: nil
        end
        utf8 = bytes.dup.force_encoding(Encoding::UTF_8)
        raise Error.new(:invalid_request), cause: nil unless utf8.valid_encoding?
        result = JSON.parse(utf8, object_class: StrictObject, allow_duplicate_key: false, max_nesting: 12)
        raise Error.new(:invalid_request), cause: nil unless result.is_a?(Hash) && (result.keys - keys).empty?
        result
      rescue JSON::ParserError
        raise Error.new(:invalid_request), cause: nil
      end

      def self.scopes(value)
        unless value.instance_of?(Array) && value.size.between?(1, 32) &&
               value.all? { _1.instance_of?(String) && _1.bytesize.between?(1, 96) } &&
               (parsed = Token.scope_list(value.join(" "))) == value
          raise Error.new(:invalid_scope), cause: nil
        end
        parsed
      rescue Token::Rejected
        raise Error.new(:invalid_scope), cause: nil
      end

      private

      def trust(issuers)
        unless issuers.instance_of?(Array) && issuers.size.between?(1, IssuerKeys::MAX_ISSUERS) &&
               issuers.all? { IssuerKeys.valid_issuer?(_1) }
          raise ArgumentError, "configure a bounded exact issuer allowlist for each role"
        end
        issuers.map { _1.b.freeze }.uniq.freeze
      end

      def allowed_issuer(compact, allowed)
        issuer = Token.federation_issuer(compact)
        fail_with(:untrusted_issuer) unless allowed.include?(issuer)
        issuer
      end

      def proof(compact, kind, issuer, audience, role, person_server)
        Token.verify(compact, kind:, issuer:, audience:, resolver: @keys.fetch(role).method(:resolve),
                     clock: @clock, person_server:)
      end

      def status_for(token)
        @revocation.call(kind: token.kind, issuer: token.issuer, jti: token.jti)
      rescue StandardError
        fail_with(:revocation_unavailable)
      end

      def epoch?(value) = value.instance_of?(Integer) && value.between?(0, MAX_TIME)
      def fail_with(code) = raise(Error.new(code), cause: nil)
    end
    private_constant :Proofs
  end
end
