# frozen_string_literal: true

require_relative "../ps_authorization/resource"
require_relative "proofs"
require_relative "server_wire"

module AAuth
  module FederatedAuthorization
    # Host-facing AS protocol primitives. The Host authenticates its ingress,
    # owns authorization policy and pending persistence, and atomically records
    # issuance. A verified exchange alone is not a grant.
    class AccessServer
      Evidence = Data.define(:person_server, :subject, :resource, :agent_issuer, :agent_id, :requested_scopes, :expires_at) do
        include PSAuthorization.const_get(:Token, false)::Redacted
      end
      Grant = Data.define(:auth_token, :expires_in) do
        include PSAuthorization.const_get(:Token, false)::Redacted
        def body = JSON.generate("auth_token" => auth_token, "expires_in" => expires_in).freeze
      end

      class Exchange
        include PSAuthorization.const_get(:Token, false)::Redacted
        attr_reader :evidence
        def initialize(owner:, proofs:, evidence:, initial_expires:, pending_target: nil)
          @owner, @proofs, @evidence, @initial_expires, @pending_target =
            owner, proofs, evidence, initial_expires, pending_target
          freeze
        end
        private_class_method :new
        def initialize_copy(*) = raise(TypeError, "exchange is not copyable")
        private
        attr_reader :owner, :proofs, :initial_expires, :pending_target
      end
      class Continuation
        include PSAuthorization.const_get(:Token, false)::Redacted
        attr_reader :method, :target, :verified_body

        def initialize(exchange, wire)
          @exchange, @wire = exchange, wire
          @method, @target, @verified_body = wire.method, wire.target, wire.verified_body
          freeze
        end
        private_class_method :new
        def initialize_copy(*) = raise(TypeError, "continuation is not copyable")
        private
        attr_reader :exchange, :wire
      end
      private_constant :Exchange, :Continuation

      def initialize(issuer:, token_target:, trusted_person_servers:, trusted_resources:, trusted_agent_providers:,
                     signing_key:, key_id:, post:, revocation:, claim_issuance:, clock: nil, monotonic_clock: nil,
                     transport: nil, fetch_budget: nil, observation_max_age: 30)
        unless IssuerKeys.valid_issuer?(issuer) && RequestPolicy.valid_target?(token_target) &&
               !token_target.start_with?("//") && !token_target.include?("?") &&
               signing_key.instance_of?(OpenSSL::PKey::PKey) && signing_key.oid == "ED25519" &&
               key_id.instance_of?(String) && /\A[!-~]{1,255}\z/.match?(key_id) && claim_issuance.respond_to?(:call)
          raise ArgumentError, "configure a canonical AS, token route, signing key and atomic issuer"
        end
        @issuer, @key_id, @target = [issuer, key_id, token_target].map { _1.b.freeze }
        @signing_key, @claim = signing_key, claim_issuance
        @proofs = Proofs.new(access_server: @issuer, person_servers: trusted_person_servers, resources: trusted_resources,
                            agent_providers: trusted_agent_providers, revocation:, clock:, monotonic_clock:,
                            transport:, fetch_budget:, observation_max_age:)
        @wire = ServerWire::Verifier.new(authority: @issuer.delete_prefix("https://"),
                                         trusted_person_servers:, key_resolver: @proofs.method(:person_key), post:, clock:)
        freeze
      end

      def admit_request(authority:, target:, headers:, body:)
        fail_with(:unexpected_target) unless target == @target
        wire = @wire.verify_request(method: "POST", authority:, target:, headers:, body:)
        fail_with(:unexpected_target) unless wire.target == @target
        data = Proofs.object(wire.verified_body, keys: %w[resource_token agent_token presented_token])
        bundle = @proofs.validate(data, person_server: wire.issuer)
        ensure_current(bundle, wire.expires_at)
        evidence = Evidence.new(person_server: wire.issuer, subject: bundle.resource.subject,
                                resource: bundle.resource.issuer, agent_issuer: bundle.agent.issuer,
                                agent_id: bundle.agent.subject, requested_scopes: bundle.resource.scopes,
                                expires_at: [bundle.resource.expires_at, bundle.agent.expires_at, bundle.presented.expires_at].min)
        Exchange.send(:new, owner: self, proofs: bundle, evidence:, initial_expires: wire.expires_at)
      rescue ServerWire::Error => error
        fail_with(error.code)
      end

      # The Host allocates and controls this unguessable relative target,
      # expiry and terminal state. Do not reuse a URL for another exchange.
      def hold(exchange:, pending_target:)
        bundle = context(exchange)
        fail_with(:invalid_pending) if exchange.send(:pending_target) ||
          !RequestPolicy.valid_target?(pending_target) || pending_target.start_with?("//") ||
          pending_target == @target || pending_target.include?("?")
        ensure_current(bundle, exchange.send(:initial_expires))
        Exchange.send(:new, owner: self, proofs: bundle, evidence: exchange.evidence,
                       initial_expires: nil, pending_target: pending_target.b.freeze)
      end

      # No storage or automatic response is performed by this verifier. The
      # Host uses only verified_body and enforces the current pending state.
      def admit_continuation(exchange:, method:, authority:, target:, headers:, body: nil)
        bundle = context(exchange)
        wanted = exchange.send(:pending_target)
        fail_with(:invalid_pending) unless wanted && wanted == target
        wire = @wire.verify_request(method:, authority:, target:, headers:, body:)
        fail_with(:invalid_pending) unless wire.target == wanted && wire.issuer == bundle.resource.ps
        ensure_current(bundle, wire.expires_at)
        Continuation.send(:new, exchange, wire)
      rescue ServerWire::Error => error
        fail_with(error.code)
      end

      # claim_issuance receives a stable challenge ID, trusted evidence and
      # approved scopes. Atomically recheck live trust, policy, revocation and
      # pending state in that adapter and claim once across workers. A claimed
      # issuance must not be silently rolled back on signing/transport failure.
      def issue(exchange:, scopes:, lifetime: 3600, continuation: nil)
        bundle = context(exchange)
        wire_expires = exchange.send(:initial_expires)
        if exchange.send(:pending_target)
          fail_with(:invalid_pending) unless continuation.instance_of?(Continuation) &&
            continuation.send(:exchange).equal?(exchange)
          wire_expires = continuation.send(:wire).expires_at
        else
          fail_with(:invalid_pending) if continuation
        end
        grants = Proofs.scopes(scopes)
        fail_with(:invalid_scope) unless (grants - bundle.resource.scopes).empty?
        fail_with(:invalid_lifetime) unless lifetime.instance_of?(Integer) && lifetime.between?(1, 3600)
        ensure_current(bundle, wire_expires)
        result = claim(bundle, exchange.evidence, grants)
        fail_with(:issuance_denied) unless result.equal?(true)
        ensure_current(bundle, wire_expires)
        at = @proofs.time.to_i
        expires = [at + lifetime, bundle.agent.expires_at, bundle.presented.expires_at].min
        fail_with(:expired_jwt) unless expires > @proofs.time

        key = bundle.agent.key
        raw = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
        confirmation = {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64(raw)}
        confirmation["kid"] = bundle.agent.key_id if bundle.agent.key_id
        header = {"typ" => "aa-auth+jwt", "alg" => "Ed25519", "kid" => @key_id}
        claims = {"iss" => @issuer, "aud" => bundle.resource.issuer, "dwk" => "aauth-access.json",
                  "ps" => bundle.resource.ps, "sub" => bundle.resource.subject, "cnf" => {"jwk" => confirmation},
                  "scope" => grants.join(" "), "jti" => SecureRandom.hex(24), "iat" => at, "exp" => expires}
        input = [header, claims].map { b64(JSON.generate(_1)) }.join(".")
        wire = "#{input}.#{b64(@signing_key.sign(nil, input))}".freeze
        ensure_current(bundle, wire_expires)
        remaining = expires - @proofs.time.ceil
        fail_with(:expired_jwt) unless remaining.positive?
        Grant.new(auth_token: wire, expires_in: remaining)
      rescue OpenSSL::OpenSSLError
        fail_with(:signing_unavailable)
      end

      private

      def ensure_current(bundle, wire_expires)
        fail_with(:expired_request) if wire_expires && @proofs.time >= wire_expires
        @proofs.current(bundle)
        fail_with(:expired_request) if wire_expires && @proofs.time >= wire_expires
      end

      def context(exchange)
        fail_with(:invalid_exchange) unless exchange.instance_of?(Exchange) && exchange.send(:owner).equal?(self)
        exchange.send(:proofs)
      end

      def claim(bundle, evidence, scopes)
        id = OpenSSL::Digest::SHA256.hexdigest(JSON.generate([@issuer, bundle.resource.issuer, bundle.resource.jti]))
        @claim.call(id:, evidence:, scopes:)
      rescue StandardError
        fail_with(:issuance_unavailable)
      end

      def b64(value) = Base64.urlsafe_encode64(value, padding: false)
      def fail_with(code) = raise(Error.new(code), cause: nil)
    end
  end
end
