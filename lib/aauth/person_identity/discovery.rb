# frozen_string_literal: true

require_relative "../issuer_keys"

module AAuth
  module PersonIdentity
    # Internal PS-only resolver. AP and PS trust/key caches never share entries.
    # Deployments requiring a collective fetch cap can supply a shared budget.
    class Discovery
      class Unavailable < StandardError; end
      class InvalidIssuer < StandardError; end
      class IssuerMissing < InvalidIssuer; end
      class IssuerMismatch < InvalidIssuer; end

      PATH = "/.well-known/aauth-person.json"
      MIN_INTERVAL = IssuerKeys::MIN_INTERVAL
      MAX_BACKOFF = IssuerKeys::MAX_BACKOFF
      MAX_BYTES = IssuerKeys::MAX_BYTES
      MAX_KEYS = IssuerKeys::MAX_KEYS
      Entry = Struct.new(:lock, :keys, :expires_at, :retry_at, :last_error, :failures, keyword_init: true)
      private_constant :Entry

      class StrictObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate JSON member" if key?(key)

          super
        end
      end
      private_constant :StrictObject

      # One JWKS request per issuer per minute within this budget instance.
      class FetchBudget
        def initialize(clock)
          @clock = clock
          @next_fetch = {}
          @lock = Mutex.new
        end

        def claim(issuer)
          @lock.synchronize do
            now = @clock.call
            @next_fetch.delete_if { |_, available_at| now >= available_at }
            return false if @next_fetch.key?(issuer) || @next_fetch.size >= IssuerKeys::MAX_ISSUERS

            @next_fetch[issuer] = now + MIN_INTERVAL
            true
          end
        end
      end

      def initialize(trusted_person_servers:, transport: nil, monotonic_clock: nil, wall_clock: nil, fetch_budget: nil)
        unless trusted_person_servers.instance_of?(Array) &&
               trusted_person_servers.size.between?(1, IssuerKeys::MAX_ISSUERS) &&
               trusted_person_servers.all? { |issuer| IssuerKeys.valid_issuer?(issuer) }
          raise ArgumentError, "trusted_person_servers must contain canonical HTTPS identifiers"
        end

        @transport = transport || IssuerKeys::HTTPS.new
        @clock = monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @wall_clock = wall_clock || -> { Time.now }
        @budget = fetch_budget || FetchBudget.new(@clock)
        @entries = trusted_person_servers.to_h do |issuer|
          [issuer.dup.freeze, Entry.new(lock: Mutex.new, failures: 0)]
        end.freeze
      end

      def resolve(issuer, kid, refresh: false)
        unless IssuerKeys.valid_issuer?(issuer) && @entries.key?(issuer)
          raise InvalidIssuer, "untrusted person server"
        end
        unless kid.instance_of?(String) && kid.valid_encoding? && kid.bytesize.between?(1, 255) &&
               !/[[:cntrl:]]/.match?(kid)
          raise InvalidIssuer, "invalid key identifier"
        end

        issuer = issuer.dup.freeze
        kid = kid.dup.freeze
        entry = @entries.fetch(issuer)
        entry.lock.synchronize { resolve_entry(entry, issuer, kid, refresh) }
      end

      private

      def resolve_entry(entry, issuer, kid, refresh)
        now = @clock.call
        entry.keys = entry.expires_at = nil if entry.expires_at && now >= entry.expires_at
        current = select(entry.keys, kid)
        return current if current && !refresh

        if entry.retry_at && now < entry.retry_at
          raise entry.last_error, "person server key retrieval failed" if entry.last_error
          # The caller still must verify the signature against this fresh key.
          # A failed proof cannot force a new fetch or turn into an outage.
          return current if current
          return nil if entry.keys && !refresh

          raise Unavailable, "person server key retrieval is rate limited"
        end

        begin
          entry.retry_at = now + MIN_INTERVAL
          keys, expires_at = discover(issuer) do
            raise Unavailable, "person server key retrieval is rate limited" unless claim_budget(issuer)

            entry.retry_at = @clock.call + MIN_INTERVAL
          end
          key = select(keys, kid)
          entry.expires_at = expires_at
          entry.keys = expires_at > @clock.call ? keys : nil
          entry.failures = 0
          entry.last_error = nil
          key
        rescue Unavailable, InvalidIssuer => error
          entry.keys = entry.expires_at = nil
          entry.last_error = error.class
          entry.failures = [entry.failures + 1, 5].min
          entry.retry_at = @clock.call + [MIN_INTERVAL * (2**(entry.failures - 1)), MAX_BACKOFF].min
          raise
        end
      end

      def claim_budget(issuer)
        @budget.claim(issuer).equal?(true)
      rescue StandardError
        raise Unavailable, "person server fetch budget is unavailable", cause: nil
      end

      def discover(issuer)
        metadata, metadata_until, metadata_cacheable = fetch_json(issuer + PATH)
        raise IssuerMissing, "person server issuer is missing" unless metadata.key?("issuer")
        raise IssuerMismatch, "person server issuer does not match" unless metadata["issuer"] == issuer

        url = metadata["jwks_uri"]
        same_origin_endpoint!(url, issuer, allow_query: true)
        %w[person_token_endpoint auth_token_endpoint].each do |field|
          same_origin_endpoint!(metadata[field], issuer, allow_query: false)
        end

        yield
        set, keys_until, keys_cacheable = fetch_json(url)
        at = @clock.call
        if (metadata_cacheable && at >= metadata_until) || (keys_cacheable && at >= keys_until)
          raise Unavailable, "person server response expired during discovery"
        end
        keys = set["keys"]
        raise Unavailable, "invalid person server key set" unless keys.is_a?(Array) && keys.length <= MAX_KEYS

        [freeze_tree(keys), [metadata_until, keys_until].min]
      end

      def same_origin_endpoint!(url, issuer, allow_query:)
        uri = IssuerKeys.https_uri(url)
        unless uri.host == issuer.delete_prefix("https://") && uri.port == 443 && !uri.userinfo &&
               (allow_query || !uri.query)
          raise InvalidIssuer, "person server endpoint violates origin policy"
        end
      rescue IssuerKeys::InvalidIssuer
        raise InvalidIssuer, "invalid person server endpoint", cause: nil
      end

      def fetch_json(url)
        response = @transport.call(url)
        response = IssuerKeys::Response.new(body: response) if response.instance_of?(String)
        unless response.instance_of?(IssuerKeys::Response) && response.body.instance_of?(String) &&
               response.body.bytesize <= MAX_BYTES
          raise Unavailable, "invalid person server response"
        end

        source = response.body.dup.force_encoding(Encoding::UTF_8)
        raise Unavailable, "invalid person server response encoding" unless source.valid_encoding?

        document = JSON.parse(source, object_class: StrictObject, allow_duplicate_key: false, max_nesting: 20)
        raise Unavailable, "invalid person server response" unless document.is_a?(Hash)

        freshness = ttl(response)
        [document, @clock.call + freshness, freshness.positive?]
      rescue StandardError
        raise Unavailable, "person server response is unavailable", cause: nil
      end

      def ttl(response)
        directives = response.cache_control.to_s.split(",").map { |directive| directive.strip.downcase }
        return 0 if directives.any? { |directive| /\A(?:no-store|no-cache)(?:\z|[ \t]*=)/.match?(directive) }

        age = [Integer(response.age.to_s, exception: false) || 0, 0].max
        freshness = directives.filter_map { |directive| directive[/\Amax-age="?(\d{1,10})"?\z/, 1]&.to_i }
        seconds = if freshness.any?
                    freshness.min - age
                  elsif response.expires
                    (Time.httpdate(response.expires) - @wall_clock.call).floor
                  else
                    IssuerKeys::DEFAULT_TTL - age
                  end
        if seconds.negative? || (seconds.zero? && age.positive?)
          raise Unavailable, "person server response is already stale"
        end

        [seconds, IssuerKeys::MAX_TTL].min
      rescue ArgumentError
        0
      end

      def select(keys, kid)
        matches = keys&.select { |key| key.is_a?(Hash) && key["kid"] == kid }
        raise InvalidIssuer, "ambiguous person server key identifier" if matches && matches.size > 1

        matches&.first
      end

      def freeze_tree(value)
        case value
        when Hash then value.each_value { |item| freeze_tree(item) }
        when Array then value.each { |item| freeze_tree(item) }
        end
        value.freeze
      end
    end
  end
end
