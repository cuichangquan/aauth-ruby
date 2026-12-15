# frozen_string_literal: true

require_relative "../ps_authorization/resource"
require_relative "discovery"

module AAuth
  module FederatedAuthorization
    # Opt into four-party admission on a Resource route. The Access Server
    # evaluates the requested grant. The Host still enforces its own policy
    # against the verified person pair and scope before any business dispatch.
    #
    # Use an explicit 401 challenge. PS/AS deferred authorization does not
    # enable Resource-held invocation in this profile.
    class Resource < PSAuthorization::Resource
      def initialize(access_server:, person_server:, **options)
        unless IssuerKeys.valid_issuer?(access_server) && access_server != person_server &&
               access_server != options[:resource_id]
          raise ArgumentError, "configure a distinct canonical HTTPS Access Server identifier"
        end

        @federation_access_server = access_server.b.freeze
        super(person_server:, **options)
      end

      private

      def federation_access_server = @federation_access_server

      def federation_access_resolver(access_server, transport:, monotonic_clock:, fetch_budget:)
        Discovery.new(role: :access, trusted_issuers: [access_server], transport:, monotonic_clock:,
                      fetch_budget:).method(:resolve)
      end
    end
  end
end
