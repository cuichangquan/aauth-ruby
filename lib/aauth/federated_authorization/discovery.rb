# frozen_string_literal: true

require_relative "../person_identity/discovery"
require_relative "../request_policy"

module AAuth
  module FederatedAuthorization
    # Select a role before reading metadata; sharing an origin does not
    # authorize a fallback to the key published for another role.
    class Discovery < PersonIdentity::Discovery
      ROLES = {access: "aauth-access.json", resource: "aauth-resource.json", person: "aauth-person.json"}.freeze
      private_constant :ROLES

      def initialize(role:, trusted_issuers:, **options)
        raise ArgumentError, "unsupported metadata role" unless ROLES.key?(role)

        @role = role
        super(trusted_person_servers: trusted_issuers, **options)
      end

      def auth_endpoint(issuer)
        raise InvalidIssuer unless @role == :access

        document, = metadata(issuer)
        uri = IssuerKeys.https_uri(document.fetch("auth_token_endpoint"))
        path = uri.path.empty? ? "/" : uri.path
        raise InvalidIssuer unless RequestPolicy.valid_target?(path) && !path.start_with?("//")

        path.freeze
      rescue KeyError, IssuerKeys::InvalidIssuer
        raise InvalidIssuer, "invalid Access Server endpoint", cause: nil
      end

      private

      def metadata(issuer)
        raise InvalidIssuer unless @entries.key?(issuer)

        document, expiry, cacheable = fetch_json("#{issuer}/.well-known/#{ROLES.fetch(@role)}")
        raise IssuerMissing unless document.key?("issuer")
        raise IssuerMismatch unless document["issuer"] == issuer

        same_origin_endpoint!(document["jwks_uri"], issuer, allow_query: true)
        same_origin_endpoint!(document["auth_token_endpoint"], issuer, allow_query: false) if @role == :access
        [document, expiry, cacheable]
      end

      def discover(issuer)
        return super if @role == :person

        document, metadata_until, metadata_cacheable = metadata(issuer)
        yield
        set, keys_until, keys_cacheable = fetch_json(document["jwks_uri"])
        at = @clock.call
        raise Unavailable if (metadata_cacheable && metadata_until <= at) || (keys_cacheable && keys_until <= at)

        keys = set["keys"]
        raise Unavailable unless keys.instance_of?(Array) && keys.size <= MAX_KEYS

        [freeze_tree(keys), [metadata_until, keys_until].min]
      end
    end
  end
end
