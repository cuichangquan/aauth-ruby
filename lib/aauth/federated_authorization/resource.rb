# frozen_string_literal: true

require_relative "../ps_authorization/resource"
require_relative "discovery"

module AAuth
  module FederatedAuthorization
    # Opt into four-party admission on a Resource route. The Access Server
    # evaluates the requested grant. The Host still enforces its own policy
    # against the verified person pair and scope before any business dispatch.
    #
    # Default to a 401 challenge. Holding a Resource invocation requires a
    # separate host opt-in, store and dedicated GET route.
    class Resource < PSAuthorization::Resource
      def initialize(access_server:, person_server:, resource_hold: false, **options)
        unless IssuerKeys.valid_issuer?(access_server) && access_server != person_server &&
               access_server != options[:resource_id]
          raise ArgumentError, "configure a distinct canonical HTTPS Access Server identifier"
        end

        unless resource_hold.equal?(true) || resource_hold.equal?(false)
          raise ArgumentError, "resource_hold must be true or false"
        end
        if resource_hold && !options[:pending_store]
          raise ArgumentError, "configure a pending store for Resource hold"
        end

        @federation_access_server, @federation_resource_hold = access_server.b.freeze, resource_hold
        super(person_server:, **options)
      end

      private

      def federation_access_server = @federation_access_server
      def federation_resource_hold? = @federation_resource_hold

      def federation_access_resolver(access_server, transport:, monotonic_clock:, fetch_budget:)
        Discovery.new(role: :access, trusted_issuers: [access_server], transport:, monotonic_clock:,
                      fetch_budget:).method(:resolve)
      end
    end
  end
end
